use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::{Datelike, Timelike};

use crate::util::is_safe_relative;

/// A file to place in a ZIP archive.
#[derive(Debug, Clone)]
pub struct ZipFile {
    /// Archive path (always `/` separated, no leading slash).
    pub name: String,
    pub source: PathBuf,
    pub executable: bool,
}

struct CentralRecord {
    name: Vec<u8>,
    crc: u32,
    size: u32,
    offset: u32,
    executable: bool,
}

/// Write a ZIP archive using the *store* method.
///
/// No ZIP crate is a workspace dependency, so this small writer implements the
/// container directly. Stored entries are valid ZIP files readable by Windows
/// Explorer, Info-ZIP, 7-Zip and Python's `zipfile`; the trade-off is no
/// compression. Resources are binary language/skin/database payloads which
/// compress poorly anyway, and determinism is more valuable for CI artifacts.
pub fn write_zip(zip_path: &Path, files: &[ZipFile]) -> Result<u64> {
    if files.is_empty() {
        bail!("refusing to write an empty zip archive");
    }
    if files.len() > u16::MAX as usize {
        bail!("too many files for a non-ZIP64 archive: {}", files.len());
    }
    if let Some(parent) = zip_path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let (dos_time, dos_date) = dostime_now();

    let file =
        File::create(zip_path).with_context(|| format!("creating {}", zip_path.display()))?;
    let mut writer = BufWriter::new(file);
    let mut offset = 0u64;
    let mut central = Vec::with_capacity(files.len());

    for entry in files {
        if !is_safe_relative(Path::new(&entry.name)) {
            bail!("unsafe zip entry name: {}", entry.name);
        }
        let name = entry.name.as_bytes().to_vec();
        if name.len() > u16::MAX as usize {
            bail!("zip entry name is too long: {}", entry.name);
        }
        let (size, crc) = scan_file(&entry.source)?;
        if size > u32::MAX as u64 {
            bail!(
                "{} is too large for a non-ZIP64 archive",
                entry.source.display()
            );
        }

        let local_offset =
            u32::try_from(offset).context("archive is too large for a non-ZIP64 archive")?;

        // Local file header.
        write_u32(&mut writer, 0x0403_4b50)?;
        write_u16(&mut writer, 20)?; // version needed
        write_u16(&mut writer, 0x0800)?; // UTF-8 names
        write_u16(&mut writer, 0)?; // store
        write_u16(&mut writer, dos_time)?;
        write_u16(&mut writer, dos_date)?;
        write_u32(&mut writer, crc)?;
        write_u32(&mut writer, size as u32)?;
        write_u32(&mut writer, size as u32)?;
        write_u16(&mut writer, name.len() as u16)?;
        write_u16(&mut writer, 0)?; // extra field length
        writer.write_all(&name)?;
        offset += 30 + name.len() as u64;

        let copied = copy_file(&entry.source, &mut writer)?;
        if copied != size {
            bail!(
                "{} changed while packaging (expected {size} bytes, copied {copied})",
                entry.source.display()
            );
        }
        offset += copied;

        central.push(CentralRecord {
            name,
            crc,
            size: size as u32,
            offset: local_offset,
            executable: entry.executable,
        });
    }

    let central_offset =
        u32::try_from(offset).context("archive is too large for a non-ZIP64 archive")?;
    let mut central_size: u64 = 0;
    for record in &central {
        central_size += 46 + record.name.len() as u64;
        write_u32(&mut writer, 0x0201_4b50)?;
        write_u16(&mut writer, 0x031E)?; // made by Unix, spec 3.0
        write_u16(&mut writer, 20)?;
        write_u16(&mut writer, 0x0800)?;
        write_u16(&mut writer, 0)?;
        write_u16(&mut writer, dos_time)?;
        write_u16(&mut writer, dos_date)?;
        write_u32(&mut writer, record.crc)?;
        write_u32(&mut writer, record.size)?;
        write_u32(&mut writer, record.size)?;
        write_u16(&mut writer, record.name.len() as u16)?;
        write_u16(&mut writer, 0)?; // extra
        write_u16(&mut writer, 0)?; // comment
        write_u16(&mut writer, 0)?; // disk number
        write_u16(&mut writer, 0)?; // internal attrs
        let mode = if record.executable {
            0o100755
        } else {
            0o100644
        };
        write_u32(&mut writer, mode << 16)?;
        write_u32(&mut writer, record.offset)?;
        writer.write_all(&record.name)?;
    }

    let central_size = u32::try_from(central_size).context("central directory too large")?;
    let entry_count = central.len() as u16;
    write_u32(&mut writer, 0x0605_4b50)?;
    write_u16(&mut writer, 0)?;
    write_u16(&mut writer, 0)?;
    write_u16(&mut writer, entry_count)?;
    write_u16(&mut writer, entry_count)?;
    write_u32(&mut writer, central_size)?;
    write_u32(&mut writer, central_offset)?;
    write_u16(&mut writer, 0)?;
    writer.flush()?;

    let size = fs::metadata(zip_path)
        .with_context(|| format!("reading zip size for {}", zip_path.display()))?
        .len();
    Ok(size)
}

fn scan_file(path: &Path) -> Result<(u64, u32)> {
    let file = File::open(path).with_context(|| format!("opening {} for zip", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    let mut crc = 0xFFFF_FFFFu32;
    let table = crc_table();
    loop {
        let read = reader
            .read(&mut buffer)
            .with_context(|| format!("reading {}", path.display()))?;
        if read == 0 {
            break;
        }
        total += read as u64;
        for byte in &buffer[..read] {
            let index = ((crc ^ u32::from(*byte)) & 0xFF) as usize;
            crc = table[index] ^ (crc >> 8);
        }
    }
    Ok((total, crc ^ 0xFFFF_FFFF))
}

fn copy_file(path: &Path, writer: &mut impl Write) -> Result<u64> {
    let file = File::open(path).with_context(|| format!("opening {} for zip", path.display()))?;
    let mut reader = BufReader::new(file);
    io::copy(&mut reader, writer).with_context(|| format!("copying {} into zip", path.display()))
}

fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    for (index, slot) in table.iter_mut().enumerate() {
        let mut value = index as u32;
        for _ in 0..8 {
            value = if value & 1 != 0 {
                0xEDB8_8320 ^ (value >> 1)
            } else {
                value >> 1
            };
        }
        *slot = value;
    }
    table
}

fn dostime_now() -> (u16, u16) {
    let now = chrono::Local::now();
    let year = now.year().clamp(1980, 2107) as u16;
    let date = ((year - 1980) << 9) | ((now.month() as u16) << 5) | (now.day() as u16);
    let time =
        ((now.hour() as u16) << 11) | ((now.minute() as u16) << 5) | (now.second() as u16 / 2);
    (time, date)
}

fn write_u16(writer: &mut impl Write, value: u16) -> io::Result<()> {
    writer.write_all(&value.to_le_bytes())
}

fn write_u32(writer: &mut impl Write, value: u32) -> io::Result<()> {
    writer.write_all(&value.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::crc32;

    fn read_u16(bytes: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([bytes[at], bytes[at + 1]])
    }

    fn read_u32(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    }

    #[test]
    fn writes_readable_store_entries() {
        let dir = tempfile::tempdir().expect("temp dir");
        let first = dir.path().join("first.txt");
        let second = dir.path().join("second.bin");
        fs::write(&first, b"hello zip").expect("write");
        fs::write(&second, [0u8, 1, 2, 3]).expect("write");
        let zip_path = dir.path().join("test.zip");
        let files = vec![
            ZipFile {
                name: "pkg/first.txt".into(),
                source: first,
                executable: false,
            },
            ZipFile {
                name: "pkg/bin/second.bin".into(),
                source: second,
                executable: true,
            },
        ];
        let size = write_zip(&zip_path, &files).expect("write zip");
        let bytes = fs::read(&zip_path).expect("read zip");
        assert_eq!(size, bytes.len() as u64);
        assert_eq!(read_u32(&bytes, 0), 0x0403_4b50);

        let name_len = read_u16(&bytes, 26) as usize;
        let extra_len = read_u16(&bytes, 28) as usize;
        let name = std::str::from_utf8(&bytes[30..30 + name_len]).expect("utf8");
        assert_eq!(name, "pkg/first.txt");
        let data_start = 30 + name_len + extra_len;
        let data_len = read_u32(&bytes, 18) as usize;
        assert_eq!(&bytes[data_start..data_start + data_len], b"hello zip");
        assert_eq!(
            read_u32(&bytes, 14),
            crc32(&bytes[data_start..data_start + data_len])
        );

        let eocd = bytes.len() - 22;
        assert_eq!(read_u32(&bytes, eocd), 0x0605_4b50);
        assert_eq!(read_u16(&bytes, eocd + 10), 2);
        let central_offset = read_u32(&bytes, eocd + 16) as usize;
        assert_eq!(read_u32(&bytes, central_offset), 0x0201_4b50);
    }

    #[test]
    fn rejects_unsafe_names() {
        let dir = tempfile::tempdir().expect("temp dir");
        let source = dir.path().join("x");
        fs::write(&source, b"x").expect("write");
        let files = vec![ZipFile {
            name: "../x".into(),
            source,
            executable: false,
        }];
        assert!(write_zip(&dir.path().join("bad.zip"), &files).is_err());
    }
}
