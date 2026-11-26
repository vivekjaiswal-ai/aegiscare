use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::Local;

/// Logger that reproduces the product's log format:
/// UTF-16LE with BOM, CRLF line endings, and
/// `YYYY-MM-DD HH:MM:SS.mmm  message`.
///
/// Observed in `ASC.log`, `ASCService.log`, `AutoSweep.log`, `Display.log`,
/// `RegScan.log` and the other files shipped next to the executables.
#[derive(Clone)]
pub struct AscLogger {
    inner: Arc<Mutex<BufWriter<File>>>,
    path: PathBuf,
    echo: bool,
    prefix: Arc<Mutex<String>>,
}

impl AscLogger {
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let mut writer = BufWriter::new(file);
        // Only write a BOM when the file is new/empty.
        let len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if len == 0 {
            writer.write_all(&[0xFF, 0xFE])?;
            writer.flush()?;
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(writer)),
            path,
            echo: std::env::var_os("ASC_LOG_STDERR").is_some(),
            prefix: Arc::new(Mutex::new(String::new())),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn with_prefix(&self, prefix: impl Into<String>) -> Self {
        let mut clone = self.clone();
        clone.prefix = Arc::new(Mutex::new(prefix.into()));
        clone
    }

    pub fn line(&self, message: impl AsRef<str>) {
        let stamp = Local::now().format("%Y-%m-%d %H:%M:%S%.3f").to_string();
        let prefix = self.prefix.lock().map(|p| p.clone()).unwrap_or_default();
        let full = if prefix.is_empty() {
            format!("{stamp}  {}\r\n", message.as_ref())
        } else {
            format!("{stamp}  [{prefix}] {}\r\n", message.as_ref())
        };
        if let Ok(mut writer) = self.inner.lock() {
            let mut bytes = Vec::with_capacity(full.len() * 2);
            for unit in full.encode_utf16() {
                bytes.extend_from_slice(&unit.to_le_bytes());
            }
            let _ = writer.write_all(&bytes);
            let _ = writer.flush();
        }
        if self.echo {
            eprint!("{full}");
        }
    }

    pub fn info(&self, message: impl AsRef<str>) {
        self.line(message);
    }

    pub fn module_start(&self, module: &str) {
        self.line(format!("***** ModuleScanStart({module})"));
    }

    pub fn module_end(&self, module: &str, ms: u128, index: usize, total: usize) {
        self.line(format!(
            "***** ModuleScanEnd({ms}ms) ({index}/{total})(Module = {module})"
        ));
    }

    pub fn fix_start(&self, module: &str) {
        self.line(format!("Fix {module} Start"));
    }

    pub fn fix_end(&self, module: &str, count: u64, size: u64) {
        self.line(format!("Fix {module} end"));
        self.line(format!(
            "Fix {module} end [(FixCount = {count})(nCount = {count})]"
        ));
        self.line(format!(
            "Fix {module} end [(FixSize = {size})(nSize = {size})]"
        ));
    }

    pub fn error(&self, message: impl AsRef<str>) {
        self.line(format!("ERROR: {}", message.as_ref()));
    }

    pub fn warn(&self, message: impl AsRef<str>) {
        self.line(format!("WARN: {}", message.as_ref()));
    }
}

/// Rotate a log when it exceeds `max_bytes`, keeping one `.old` copy.
pub fn rotate_if_needed(path: impl AsRef<Path>, max_bytes: u64) -> std::io::Result<()> {
    let path = path.as_ref();
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() > max_bytes {
            let old = path.with_extension("old.log");
            let _ = std::fs::remove_file(&old);
            std::fs::rename(path, old)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_utf16_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.log");
        let logger = AscLogger::open(&path).unwrap();
        logger.info("hello");
        drop(logger);
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(&raw[..2], &[0xFF, 0xFE]);
        let (text, _, _) = encoding_rs::UTF_16LE.decode(&raw[2..]);
        assert!(text.contains("hello"));
    }
}
