use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use asc_core::AppPaths;
use md5::Context as Md5Context;
use serde::{Deserialize, Serialize};

use crate::error::{Result, UpdaterError};
use crate::manifest::{constant_time_eq_hex, UpdateManifest};

/// Hard ceiling applied to a single download unless the caller overrides it.
pub const DEFAULT_MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;

/// Outcome reported by a [`Fetcher`] after it has written into the sink.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchOutcome {
    /// Bytes appended by this call.
    pub bytes_written: u64,
    /// Total object size when the server advertises it.
    pub total_size: Option<u64>,
    /// True when a requested `Range: bytes=N-` start offset was honoured.
    pub resumed: bool,
}

/// Streaming byte source used by [`download_with_fetcher`].
///
/// The updater deliberately has no built-in network dependency by default.
/// Tests and embedders inject a fake or platform-specific implementation; the
/// optional `http` feature adds `crate::http::HttpFetcher` for plain HTTP.
pub trait Fetcher {
    fn fetch(&self, url: &str, start_at: u64, sink: &mut dyn Write) -> Result<FetchOutcome>;
}

/// Download limits and verification policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadOptions {
    pub max_bytes: u64,
    pub verify_md5: bool,
    pub resume: bool,
    /// Optional expected lower-case/upper-case SHA-256 hex digest. When set
    /// and [`Self::verify_sha256`] is true, SHA-256 is preferred over legacy MD5.
    pub expected_sha256: Option<String>,
    pub verify_sha256: bool,
    /// Reject plain `http://` downgrade URLs by default (HTTPS required).
    pub reject_http_downgrade: bool,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_DOWNLOAD_BYTES,
            verify_md5: true,
            resume: true,
            expected_sha256: None,
            verify_sha256: true,
            reject_http_downgrade: true,
        }
    }
}

/// Progress callback payload. `total` is the manifest size when known.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadProgress {
    pub downloaded: u64,
    pub total: Option<u64>,
}

/// Successful download details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadReport {
    pub path: PathBuf,
    pub bytes: u64,
    /// Lower-case MD5 of the downloaded file.
    pub md5: String,
    /// Lower-case SHA-256 of the downloaded file.
    #[serde(default)]
    pub sha256: String,
    /// Bytes that were already present in the `.part` file and kept.
    pub resumed_from: u64,
    /// True when a manifest SHA-256 or legacy MD5 was checked and matched.
    pub verified: bool,
}

/// Path of the temporary file used while downloading `dest`: `<name>.part`.
pub fn part_path(dest: impl AsRef<Path>) -> PathBuf {
    let dest = dest.as_ref();
    let mut name = OsString::from(dest.file_name().unwrap_or_default());
    name.push(".part");
    dest.with_file_name(name)
}

/// Download with the crate's built-in fetcher.
///
/// Without the `http` feature this returns [`UpdaterError::HttpDisabled`] and
/// performs no network I/O. Use [`download_with_fetcher`] to inject a fake.
pub fn download<P>(
    manifest: &UpdateManifest,
    dest: impl AsRef<Path>,
    progress: P,
) -> Result<DownloadReport>
where
    P: FnMut(DownloadProgress),
{
    #[cfg(feature = "http")]
    {
        let fetcher = crate::http::HttpFetcher::default();
        download_with_fetcher(&fetcher, manifest, dest, progress)
    }
    #[cfg(not(feature = "http"))]
    {
        let _ = (manifest, dest, progress);
        Err(UpdaterError::HttpDisabled)
    }
}

/// Download using an injected [`Fetcher`] with default options.
pub fn download_with_fetcher<F, P>(
    fetcher: &F,
    manifest: &UpdateManifest,
    dest: impl AsRef<Path>,
    progress: P,
) -> Result<DownloadReport>
where
    F: Fetcher + ?Sized,
    P: FnMut(DownloadProgress),
{
    download_with_options(
        fetcher,
        manifest,
        dest,
        &DownloadOptions::default(),
        progress,
    )
}

/// Streaming download with resume, size cap, MD5 verification and atomic
/// `.part` promotion.
pub fn download_with_options<F, P>(
    fetcher: &F,
    manifest: &UpdateManifest,
    dest: impl AsRef<Path>,
    options: &DownloadOptions,
    mut progress: P,
) -> Result<DownloadReport>
where
    F: Fetcher + ?Sized,
    P: FnMut(DownloadProgress),
{
    let dest = dest.as_ref();
    let url = manifest.url.trim();
    if url.is_empty() {
        return Err(UpdaterError::UnsupportedUrl(
            "update manifest has no download URL".into(),
        ));
    }
    if options.reject_http_downgrade && url.to_ascii_lowercase().starts_with("http://") {
        return Err(UpdaterError::InsecureHttpRejected(url.to_string()));
    }
    if manifest.size > options.max_bytes {
        return Err(UpdaterError::TooLarge {
            limit: options.max_bytes,
            needed: manifest.size,
        });
    }

    let parent = dest
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| UpdaterError::io(parent, e))?;

    let part = part_path(dest);
    let mut offset = if options.resume {
        file_len(&part)?.unwrap_or(0)
    } else {
        0
    };
    if !options.resume && part.exists() {
        fs::remove_file(&part).map_err(|e| UpdaterError::io(&part, e))?;
    }
    if offset > options.max_bytes {
        let _ = fs::remove_file(&part);
        return Err(UpdaterError::TooLarge {
            limit: options.max_bytes,
            needed: offset,
        });
    }
    if manifest.size > 0 && offset > manifest.size {
        // A previous attempt belongs to a different object.
        let _ = fs::remove_file(&part);
        offset = 0;
    }

    let known_total = if manifest.size > 0 {
        Some(manifest.size)
    } else {
        None
    };
    let need_fetch = !(manifest.size > 0 && offset == manifest.size);
    let mut resumed_from = if need_fetch { 0 } else { offset };
    let mut advertised_total = None;
    let mut attempts = 0u8;

    if need_fetch {
        loop {
            if attempts >= 2 {
                return Err(UpdaterError::Download(
                    "server repeatedly ignored the resume range".into(),
                ));
            }
            attempts += 1;

            let mut file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&part)
                .map_err(|e| UpdaterError::io(&part, e))?;
            file.set_len(offset)
                .map_err(|e| UpdaterError::io(&part, e))?;
            file.seek(SeekFrom::Start(offset))
                .map_err(|e| UpdaterError::io(&part, e))?;

            let mut capped = CappedWriter {
                inner: &mut file,
                remaining: options.max_bytes.saturating_sub(offset),
                written: offset,
                total: known_total,
                exceeded: false,
                progress: &mut progress,
            };
            let outcome = fetcher.fetch(url, offset, &mut capped);
            let exceeded = capped.exceeded;

            if exceeded {
                drop(file);
                let _ = fs::remove_file(&part);
                return Err(UpdaterError::TooLarge {
                    limit: options.max_bytes,
                    needed: options.max_bytes.saturating_add(1),
                });
            }

            let outcome = match outcome {
                Ok(outcome) => outcome,
                Err(error) => {
                    // Keep the partial file so the next call can resume.
                    return Err(error);
                }
            };
            advertised_total = outcome.total_size.or(advertised_total);

            if offset > 0 && !outcome.resumed {
                // The server sent the whole object instead of a range. Restart
                // from zero so the prefix is not duplicated.
                file.set_len(0).map_err(|e| UpdaterError::io(&part, e))?;
                file.seek(SeekFrom::Start(0))
                    .map_err(|e| UpdaterError::io(&part, e))?;
                file.flush().map_err(|e| UpdaterError::io(&part, e))?;
                offset = 0;
                continue;
            }
            if offset > 0 && outcome.resumed {
                resumed_from = offset;
            }
            file.flush().map_err(|e| UpdaterError::io(&part, e))?;
            break;
        }
    }

    let length = file_len(&part)?.ok_or_else(|| {
        UpdaterError::Download(format!("temporary file {} disappeared", part.display()))
    })?;

    if length > options.max_bytes {
        let _ = fs::remove_file(&part);
        return Err(UpdaterError::TooLarge {
            limit: options.max_bytes,
            needed: length,
        });
    }
    if let Some(total) = advertised_total {
        if total > options.max_bytes {
            let _ = fs::remove_file(&part);
            return Err(UpdaterError::TooLarge {
                limit: options.max_bytes,
                needed: total,
            });
        }
    }
    if manifest.size > 0 && length != manifest.size {
        let _ = fs::remove_file(&part);
        return Err(UpdaterError::SizeMismatch {
            expected: manifest.size,
            actual: length,
        });
    }

    let actual_sha256 = sha256_file(&part)?;
    let actual_md5 = md5_file(&part)?;
    let verified = if let Some(expected_sha256) = options
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && options.verify_sha256)
    {
        if !constant_time_eq_hex(expected_sha256, &actual_sha256) {
            let _ = fs::remove_file(&part);
            return Err(UpdaterError::Sha256Mismatch {
                expected: expected_sha256.to_ascii_lowercase(),
                actual: actual_sha256,
            });
        }
        true
    } else if manifest.has_md5() && options.verify_md5 {
        if !manifest.md5_matches(&actual_md5) {
            let _ = fs::remove_file(&part);
            return Err(UpdaterError::Md5Mismatch {
                expected: manifest.md5.clone(),
                actual: actual_md5,
            });
        }
        true
    } else {
        false
    };

    replace_file(&part, dest)?;
    progress(DownloadProgress {
        downloaded: length,
        total: Some(length),
    });

    Ok(DownloadReport {
        path: dest.to_path_buf(),
        bytes: length,
        md5: actual_md5,
        sha256: actual_sha256,
        resumed_from,
        verified,
    })
}

/// Download a manifest payload directly into `paths.update_cache_dir()`.
pub fn download_to_cache<F, P>(
    fetcher: &F,
    paths: &AppPaths,
    manifest: &UpdateManifest,
    options: &DownloadOptions,
    progress: P,
) -> Result<DownloadReport>
where
    F: Fetcher + ?Sized,
    P: FnMut(DownloadProgress),
{
    let raw_name = manifest
        .url_file_name()
        .unwrap_or_else(|| "update.bin".to_string());
    let file_name = asc_core::util::sanitize_file_name(&raw_name);
    let dest = paths.update_cache_dir().join(file_name);
    download_with_options(fetcher, manifest, dest, options, progress)
}

/// Opt-in HTTPS transport backed by the system TLS stack (`curl` on Unix,
/// `curl.exe` / PowerShell on Windows).
///
/// Offline by default (`online_allowed = false`), rejecting plain-HTTP
/// downgrades unless `allow_http_downgrade` is explicitly enabled.
#[derive(Debug, Clone)]
pub struct SystemHttpsFetcher {
    pub online_allowed: bool,
    pub allow_http_downgrade: bool,
    pub timeout: Duration,
}

impl Default for SystemHttpsFetcher {
    fn default() -> Self {
        Self {
            online_allowed: false,
            allow_http_downgrade: false,
            timeout: Duration::from_secs(30),
        }
    }
}

impl SystemHttpsFetcher {
    pub fn offline() -> Self {
        Self::default()
    }

    pub fn online() -> Self {
        Self {
            online_allowed: true,
            ..Self::default()
        }
    }

    pub fn validate_url(&self, url: &str) -> Result<()> {
        let lower = url.trim().to_ascii_lowercase();
        if lower.starts_with("https://") {
            return Ok(());
        }
        if lower.starts_with("http://") {
            if self.allow_http_downgrade {
                return Ok(());
            }
            return Err(UpdaterError::InsecureHttpRejected(url.to_string()));
        }
        Err(UpdaterError::UnsupportedUrl(url.to_string()))
    }
}

impl Fetcher for SystemHttpsFetcher {
    fn fetch(&self, url: &str, start_at: u64, sink: &mut dyn Write) -> Result<FetchOutcome> {
        if !self.online_allowed {
            return Err(UpdaterError::HttpDisabled);
        }
        self.validate_url(url)?;

        let secs = self.timeout.as_secs().max(1).to_string();
        let proto = if self.allow_http_downgrade {
            "=http,https"
        } else {
            "=https"
        };

        #[cfg(not(windows))]
        let output = {
            let mut cmd = Command::new("curl");
            cmd.args([
                "-fsSL",
                "--proto",
                proto,
                "--proto-redir",
                proto,
                "--max-time",
                &secs,
            ]);
            if start_at > 0 {
                cmd.args(["-C", &start_at.to_string()]);
            }
            cmd.arg(url);
            cmd.output()
                .map_err(|e| UpdaterError::Download(format!("failed to launch curl: {e}")))?
        };

        #[cfg(windows)]
        let output = {
            let mut cmd = Command::new("curl.exe");
            cmd.args([
                "-fsSL",
                "--proto",
                proto,
                "--proto-redir",
                proto,
                "--max-time",
                &secs,
            ]);
            if start_at > 0 {
                cmd.args(["-C", &start_at.to_string()]);
            }
            cmd.arg(url);
            cmd.output()
                .map_err(|e| UpdaterError::Download(format!("failed to launch curl.exe: {e}")))?
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(UpdaterError::Download(format!(
                "HTTPS fetch failed (status {:?}): {stderr}",
                output.status.code()
            )));
        }

        sink.write_all(&output.stdout)
            .map_err(|e| UpdaterError::Download(e.to_string()))?;
        let written = output.stdout.len() as u64;
        Ok(FetchOutcome {
            bytes_written: written,
            total_size: Some(start_at.saturating_add(written)),
            resumed: start_at > 0,
        })
    }
}

/// SHA-256 of an in-memory buffer, lower-case hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    asc_core::util::sha256_hex(bytes)
}

/// SHA-256 of a file on disk, lower-case hex.
pub fn sha256_file(path: &Path) -> Result<String> {
    asc_core::util::hash_file(path).map_err(|e| UpdaterError::io(path, e))
}

/// MD5 of an in-memory buffer, lower-case hex.
pub fn md5_hex(bytes: &[u8]) -> String {
    let mut context = Md5Context::new();
    context.consume(bytes);
    format!("{:x}", context.compute())
}

fn md5_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).map_err(|e| UpdaterError::io(path, e))?;
    let mut context = Md5Context::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| UpdaterError::io(path, e))?;
        if read == 0 {
            break;
        }
        context.consume(&buffer[..read]);
    }
    Ok(format!("{:x}", context.compute()))
}

fn file_len(path: &Path) -> Result<Option<u64>> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(Some(metadata.len())),
        Ok(_) => Err(UpdaterError::Download(format!(
            "{} is not a regular file",
            path.display()
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(UpdaterError::io(path, error)),
    }
}

fn replace_file(from: &Path, to: &Path) -> Result<()> {
    if to.exists() {
        #[cfg(windows)]
        fs::remove_file(to).map_err(|e| UpdaterError::io(to, e))?;
    }
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(first) => {
            // Windows cannot rename over an existing file; Unix succeeds above.
            if to.exists() {
                fs::remove_file(to).map_err(|e| UpdaterError::io(to, e))?;
                fs::rename(from, to).map_err(|e| UpdaterError::io(to, e))
            } else {
                Err(UpdaterError::io(to, first))
            }
        }
    }
}

struct CappedWriter<'a, 'p> {
    inner: &'a mut File,
    remaining: u64,
    written: u64,
    total: Option<u64>,
    exceeded: bool,
    progress: &'p mut dyn FnMut(DownloadProgress),
}

impl Write for CappedWriter<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            self.exceeded = true;
            return Err(io::Error::other("download size cap exceeded"));
        }
        let allowed = buf.len().min(self.remaining as usize);
        let written = self.inner.write(&buf[..allowed])?;
        self.remaining -= written as u64;
        self.written += written as u64;
        if allowed < buf.len() {
            self.exceeded = true;
        }
        (self.progress)(DownloadProgress {
            downloaded: self.written,
            total: self.total,
        });
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::UpdateManifest;
    use std::sync::Mutex;

    struct FakeFetcher {
        data: Vec<u8>,
        honor_range: bool,
        chunk: usize,
        starts: Mutex<Vec<u64>>,
    }

    impl FakeFetcher {
        fn new(data: &[u8], honor_range: bool) -> Self {
            Self {
                data: data.to_vec(),
                honor_range,
                chunk: 4,
                starts: Mutex::new(Vec::new()),
            }
        }

        fn starts(&self) -> Vec<u64> {
            self.starts.lock().expect("lock").clone()
        }
    }

    impl Fetcher for FakeFetcher {
        fn fetch(&self, _url: &str, start_at: u64, sink: &mut dyn Write) -> Result<FetchOutcome> {
            self.starts.lock().expect("lock").push(start_at);
            let start = if self.honor_range {
                (start_at as usize).min(self.data.len())
            } else {
                0
            };
            let bytes = &self.data[start..];
            for chunk in bytes.chunks(self.chunk.max(1)) {
                sink.write_all(chunk)
                    .map_err(|e| UpdaterError::Download(e.to_string()))?;
            }
            Ok(FetchOutcome {
                bytes_written: bytes.len() as u64,
                total_size: Some(self.data.len() as u64),
                resumed: self.honor_range && start_at > 0,
            })
        }
    }

    fn manifest(data: &[u8]) -> UpdateManifest {
        UpdateManifest {
            version: "1.0.0.1".into(),
            display_name: "Demo".into(),
            app_name: "DemoSetup".into(),
            url: "https://example.invalid/demo.exe".into(),
            md5: md5_hex(data).to_ascii_uppercase(),
            size: data.len() as u64,
            info: "demo".into(),
            pmt: "/S".into(),
            pmt2: "/S /Patch".into(),
        }
    }

    #[test]
    fn downloads_and_verifies_md5_atomically() {
        let data = b"hello verified download";
        let manifest = manifest(data);
        let fetcher = FakeFetcher::new(data, true);
        let temp = tempfile::tempdir().expect("tempdir");
        let dest = temp.path().join("demo.exe");

        let mut progress = Vec::new();
        let report = download_with_fetcher(&fetcher, &manifest, &dest, |p| progress.push(p))
            .expect("download");

        assert_eq!(report.bytes, data.len() as u64);
        assert_eq!(report.md5, md5_hex(data));
        assert!(report.verified);
        assert_eq!(report.resumed_from, 0);
        assert_eq!(std::fs::read(&dest).expect("dest"), data);
        assert!(!part_path(&dest).exists());
        assert_eq!(
            progress.last().map(|p| p.downloaded),
            Some(data.len() as u64)
        );
    }

    #[test]
    fn resumes_from_an_existing_part_file_with_range() {
        let data = b"0123456789abcdefghij";
        let manifest = manifest(data);
        let fetcher = FakeFetcher::new(data, true);
        let temp = tempfile::tempdir().expect("tempdir");
        let dest = temp.path().join("demo.exe");
        std::fs::write(part_path(&dest), &data[..10]).expect("seed part");

        let report = download_with_fetcher(&fetcher, &manifest, &dest, |_| {}).expect("resume");

        assert_eq!(fetcher.starts(), vec![10]);
        assert_eq!(report.resumed_from, 10);
        assert_eq!(report.bytes, data.len() as u64);
        assert_eq!(std::fs::read(&dest).expect("dest"), data);
    }

    #[test]
    fn restarts_when_the_server_ignores_the_range_header() {
        let data = b"range-unsupported-body";
        let manifest = manifest(data);
        let fetcher = FakeFetcher::new(data, false);
        let temp = tempfile::tempdir().expect("tempdir");
        let dest = temp.path().join("demo.exe");
        std::fs::write(part_path(&dest), &data[..5]).expect("seed part");

        let report =
            download_with_fetcher(&fetcher, &manifest, &dest, |_| {}).expect("fallback download");

        assert_eq!(fetcher.starts(), vec![5, 0]);
        assert_eq!(report.resumed_from, 0);
        assert_eq!(std::fs::read(&dest).expect("dest"), data);
    }

    #[test]
    fn rejects_a_bad_md5_and_removes_the_part_file() {
        let data = b"corrupt me";
        let mut manifest = manifest(data);
        manifest.md5 = "00000000000000000000000000000000".into();
        let fetcher = FakeFetcher::new(data, true);
        let temp = tempfile::tempdir().expect("tempdir");
        let dest = temp.path().join("demo.exe");

        let error =
            download_with_fetcher(&fetcher, &manifest, &dest, |_| {}).expect_err("md5 mismatch");
        assert!(matches!(error, UpdaterError::Md5Mismatch { .. }));
        assert!(!dest.exists());
        assert!(!part_path(&dest).exists());
    }

    #[test]
    fn enforces_the_size_cap_while_streaming() {
        let data = b"1234567890";
        let mut manifest = manifest(data);
        manifest.size = 0;
        manifest.md5.clear();
        let fetcher = FakeFetcher::new(data, true);
        let temp = tempfile::tempdir().expect("tempdir");
        let dest = temp.path().join("demo.exe");
        let options = DownloadOptions {
            max_bytes: 4,
            ..DownloadOptions::default()
        };

        let error = download_with_options(&fetcher, &manifest, &dest, &options, |_| {})
            .expect_err("too large");
        assert!(matches!(error, UpdaterError::TooLarge { .. }));
        assert!(!dest.exists());
        assert!(!part_path(&dest).exists());
    }

    #[test]
    fn rejects_a_size_mismatch() {
        let data = b"short";
        let mut manifest = manifest(data);
        manifest.size = 99;
        let fetcher = FakeFetcher::new(data, true);
        let temp = tempfile::tempdir().expect("tempdir");
        let dest = temp.path().join("demo.exe");

        let error =
            download_with_fetcher(&fetcher, &manifest, &dest, |_| {}).expect_err("size mismatch");
        assert!(matches!(
            error,
            UpdaterError::SizeMismatch {
                expected: 99,
                actual: 5
            }
        ));
        assert!(!dest.exists());
    }

    #[test]
    fn skips_the_fetch_when_a_complete_part_file_exists() {
        let data = b"already complete";
        let manifest = manifest(data);
        let fetcher = FakeFetcher::new(data, true);
        let temp = tempfile::tempdir().expect("tempdir");
        let dest = temp.path().join("demo.exe");
        std::fs::write(part_path(&dest), data).expect("seed part");

        let report = download_with_fetcher(&fetcher, &manifest, &dest, |_| {})
            .expect("promote complete part");
        assert!(fetcher.starts().is_empty());
        assert_eq!(report.resumed_from, data.len() as u64);
        assert_eq!(std::fs::read(&dest).expect("dest"), data);
    }

    #[cfg(not(feature = "http"))]
    #[test]
    fn default_download_is_offline_without_the_http_feature() {
        let data = b"no network";
        let manifest = manifest(data);
        let temp = tempfile::tempdir().expect("tempdir");
        let error = download(&manifest, temp.path().join("demo.exe"), |_| {}).expect_err("offline");
        assert!(matches!(error, UpdaterError::HttpDisabled));
    }

    #[test]
    fn computes_known_md5_values() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn prefers_sha256_verification_and_rejects_mismatch() {
        let data = b"sha256 verified update binary";
        let mut m = manifest(data);
        m.md5 = "00000000000000000000000000000000".into(); // legacy MD5 intentionally stale
        let fetcher = FakeFetcher::new(data, true);
        let temp = tempfile::tempdir().expect("tempdir");
        let dest = temp.path().join("pkg.bin");

        let ok_opts = DownloadOptions {
            expected_sha256: Some(sha256_hex(data)),
            ..DownloadOptions::default()
        };
        let report =
            download_with_options(&fetcher, &m, &dest, &ok_opts, |_| {}).expect("sha256 ok");
        assert!(report.verified);
        assert_eq!(report.sha256, sha256_hex(data));

        let bad_opts = DownloadOptions {
            expected_sha256: Some("0".repeat(64)),
            ..DownloadOptions::default()
        };
        let dest2 = temp.path().join("pkg2.bin");
        let err = download_with_options(&fetcher, &m, &dest2, &bad_opts, |_| {})
            .expect_err("sha256 mismatch");
        assert!(matches!(err, UpdaterError::Sha256Mismatch { .. }));
        assert!(!dest2.exists());
    }

    #[test]
    fn rejects_plain_http_downgrade_by_default_and_stages_in_update_cache() {
        let data = b"https payload";
        let mut m = manifest(data);
        m.url = "http://insecure.example.invalid/patch.exe".into();
        let fetcher = FakeFetcher::new(data, true);
        let temp = tempfile::tempdir().expect("tempdir");

        let err = download_with_fetcher(&fetcher, &m, temp.path().join("p.exe"), |_| {})
            .expect_err("http downgrade rejected");
        assert!(matches!(err, UpdaterError::InsecureHttpRejected(_)));

        let sys_offline = SystemHttpsFetcher::offline();
        let mut sink = Vec::new();
        assert!(matches!(
            sys_offline.fetch("https://example.invalid/a", 0, &mut sink),
            Err(UpdaterError::HttpDisabled)
        ));
        let sys_online = SystemHttpsFetcher::online();
        assert!(matches!(
            sys_online.validate_url("http://example.invalid/a"),
            Err(UpdaterError::InsecureHttpRejected(_))
        ));
        assert!(sys_online.validate_url("https://example.invalid/a").is_ok());

        // Staging download into update_cache_dir()
        m.url = "https://example.invalid/releases/aegis-v2.bin".into();
        let mut paths = AppPaths::discover();
        paths.install_dir = temp.path().join("install");
        paths.local_low_dir = temp.path().join("locallow");
        let report = download_to_cache(&fetcher, &paths, &m, &DownloadOptions::default(), |_| {})
            .expect("cache download");
        assert_eq!(report.path, paths.update_cache_dir().join("aegis-v2.bin"));
        assert!(report.path.is_file());
    }
}
