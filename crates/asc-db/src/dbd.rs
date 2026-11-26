//! Reader for the proprietary `*.dbd` containers shipped in `Database/`.
//!
//! The shipped container starts with a fixed 16-byte prefix followed by
//! high-entropy data. This module only verifies that prefix. It never claims
//! to decrypt an unknown payload: unless a payload is visibly zlib (the
//! observed `SysSpeed.dbd` case), the bytes are reported as
//! [`DbdPayload::Opaque`].
//!
//! The *observed* `SysSpeed.dbd` file is an unframed zlib stream (it has no
//! 16-byte prefix at all), so [`DbdFile::inspect`] accepts that single legacy
//! shape as well and reports `magic_ok = false`. All other files must carry
//! the prefix.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::ZlibDecoder;

use asc_core::error::AscError;
use asc_core::Result;

/// The fixed 16-byte prefix of shipped `.dbd` containers.
pub const DBD_MAGIC: [u8; 16] = [
    0x00, 0x08, 0xdc, 0x33, 0x45, 0xab, 0x51, 0x29, 0x5f, 0x6c, 0x14, 0x79, 0x12, 0xd7, 0x0f, 0x4b,
];

/// Lower-case hex form of [`DBD_MAGIC`] as seen in `docs/ANALYSIS.md`.
pub const DBD_MAGIC_HEX: &str = "0008dc3345ab51295f6c147912d70f4b";

/// Size of the fixed container prefix.
pub const DBD_PREFIX_LEN: usize = DBD_MAGIC.len();

/// Upper bound for a decoded zlib payload, to avoid unbounded allocation on a
/// hostile file. The shipped `SysSpeed.dbd` decodes to well under this.
pub const MAX_ZLIB_DECODED: usize = 64 * 1024 * 1024;

/// Payload interpretation of a `.dbd` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbdPayload {
    /// Bytes after the fixed prefix. They are high entropy and are *not*
    /// decrypted by this rebuild.
    Opaque { len: usize },
    /// A payload whose first two bytes are the zlib header `78 9c`.
    ///
    /// `len` is the compressed payload length; `decoded` is the inflated
    /// stream. The observed `SysSpeed.dbd` container is a sequence of zlib
    /// members separated by short framing headers, so consecutive members are
    /// inflated and concatenated. Inflating is not decrypting, and no key
    /// material is implied.
    Zlib { len: usize, decoded: Vec<u8> },
}

impl DbdPayload {
    /// Payload length as stored in the file (compressed length for zlib).
    pub fn len(&self) -> usize {
        match self {
            Self::Opaque { len } | Self::Zlib { len, .. } => *len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_opaque(&self) -> bool {
        matches!(self, Self::Opaque { .. })
    }

    pub fn is_zlib(&self) -> bool {
        matches!(self, Self::Zlib { .. })
    }

    /// Decoded bytes for a zlib payload, otherwise `None`.
    pub fn decoded(&self) -> Option<&[u8]> {
        match self {
            Self::Opaque { .. } => None,
            Self::Zlib { decoded, .. } => Some(decoded),
        }
    }
}

/// Metadata and payload classification for one `.dbd` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbdFile {
    pub path: PathBuf,
    /// True when the 16-byte [`DBD_MAGIC`] prefix was present.
    pub magic_ok: bool,
    /// Total file length including the prefix.
    pub total_len: usize,
    pub payload: DbdPayload,
}

impl DbdFile {
    /// Read and classify a `.dbd` file without ever modifying it.
    pub fn inspect(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let bytes = std::fs::read(path).map_err(|e| AscError::io(path, e))?;
        Self::from_bytes(path, &bytes)
    }

    /// Classify an in-memory container. Useful for staged resources and tests.
    pub fn from_bytes(path: impl AsRef<Path>, bytes: &[u8]) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let total_len = bytes.len();

        if total_len < 2 {
            return Err(AscError::InvalidData(format!(
                "{}: file is too short to be a .dbd container ({} bytes)",
                path.display(),
                total_len
            )));
        }

        let (magic_ok, payload) = if has_known_magic(bytes) {
            (true, &bytes[DBD_PREFIX_LEN..])
        } else if is_zlib_header(bytes) {
            // Observed legacy shape: SysSpeed.dbd is a raw zlib stream.
            (false, bytes)
        } else if total_len >= 64 {
            // `Def.dbd` in the reference installation uses a different 16-byte
            // header (`7fba6872…`) and is high-entropy. Report it honestly as
            // an unknown opaque container instead of rejecting the file.
            (false, bytes)
        } else {
            return Err(AscError::InvalidData(format!(
                "{}: missing .dbd prefix {}",
                path.display(),
                DBD_MAGIC_HEX
            )));
        };

        let payload = if is_zlib_header(payload) {
            let decoded = decode_zlib(payload).map_err(|err| {
                AscError::InvalidData(format!("{}: invalid zlib payload: {err}", path.display()))
            })?;
            DbdPayload::Zlib {
                len: payload.len(),
                decoded,
            }
        } else {
            DbdPayload::Opaque { len: payload.len() }
        };

        Ok(Self {
            path,
            magic_ok,
            total_len,
            payload,
        })
    }

    /// True when the fixed 16-byte prefix was present.
    pub fn is_known_magic(&self) -> bool {
        self.magic_ok
    }

    pub fn is_zlib(&self) -> bool {
        self.payload.is_zlib()
    }

    pub fn payload_len(&self) -> usize {
        self.payload.len()
    }
}

/// Check the fixed 16-byte prefix on a byte slice.
pub fn has_known_magic(bytes: &[u8]) -> bool {
    bytes.len() >= DBD_PREFIX_LEN && bytes[..DBD_PREFIX_LEN] == DBD_MAGIC
}

/// Read only the first bytes of a file and report whether it starts with
/// [`DBD_MAGIC`].
pub fn file_has_known_magic(path: impl AsRef<Path>) -> Result<bool> {
    let path = path.as_ref();
    let bytes = std::fs::read(path).map_err(|e| AscError::io(path, e))?;
    Ok(has_known_magic(&bytes))
}

/// Alias for [`file_has_known_magic`], matching the wording used by the
/// build contract.
pub fn is_known_magic(path: impl AsRef<Path>) -> Result<bool> {
    file_has_known_magic(path)
}

/// Verify that a file starts with [`DBD_MAGIC`], returning an error otherwise.
pub fn verify_magic(path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    let bytes = std::fs::read(path).map_err(|e| AscError::io(path, e))?;
    if has_known_magic(&bytes) {
        Ok(())
    } else {
        Err(AscError::InvalidData(format!(
            "{}: missing .dbd prefix {}",
            path.display(),
            DBD_MAGIC_HEX
        )))
    }
}

fn is_zlib_header(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x78 && bytes[1] == 0x9c
}

/// Largest gap accepted between two zlib members. `SysSpeed.dbd` places a
/// 36-byte length/index header between members.
const MAX_ZLIB_FRAMING_GAP: usize = 4096;

fn find_zlib_header(bytes: &[u8], from: usize) -> Option<usize> {
    if from >= bytes.len() {
        return None;
    }
    bytes[from..]
        .windows(2)
        .position(|window| window == [0x78, 0x9c])
        .map(|position| from + position)
}

/// Inflate one or more zlib members. The first member must start at offset 0;
/// later members may be separated by a short framing header (as observed in
/// `SysSpeed.dbd`). This is inflation only, never decryption.
fn decode_zlib(payload: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut members = 0usize;

    while members < 32 {
        let start = if members == 0 {
            0
        } else {
            match find_zlib_header(payload, offset) {
                Some(position) if position.saturating_sub(offset) <= MAX_ZLIB_FRAMING_GAP => {
                    position
                }
                _ => break,
            }
        };
        if !is_zlib_header(&payload[start..]) {
            break;
        }

        let mut decoder = ZlibDecoder::new(&payload[start..]);
        let mut member = Vec::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut failure = None;
        loop {
            match decoder.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    if member.len().saturating_add(read) > MAX_ZLIB_DECODED {
                        return Err(format!(
                            "decoded payload exceeds the {} byte safety limit",
                            MAX_ZLIB_DECODED
                        ));
                    }
                    member.extend_from_slice(&buffer[..read]);
                }
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            }
        }

        let consumed = decoder.total_in() as usize;
        if let Some(error) = failure {
            if members == 0 {
                return Err(format!("decompression failed: {error}"));
            }
            // A false-positive header in trailing framing data: keep the
            // members that already inflated cleanly.
            break;
        }
        if out.len().saturating_add(member.len()) > MAX_ZLIB_DECODED {
            return Err(format!(
                "decoded payload exceeds the {} byte safety limit",
                MAX_ZLIB_DECODED
            ));
        }
        out.extend_from_slice(&member);

        members += 1;
        if consumed == 0 {
            break;
        }
        offset = start.saturating_add(consumed);
        if offset >= payload.len() {
            break;
        }
    }

    Ok(out)
}
