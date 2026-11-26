use std::path::Path;

/// Errors produced by update metadata parsing, downloads and staging.
#[derive(Debug, thiserror::Error)]
pub enum UpdaterError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("update manifest not found: {0}")]
    ManifestNotFound(String),
    #[error("invalid update manifest: {0}")]
    InvalidManifest(String),
    #[error("download failed: {0}")]
    Download(String),
    #[error("download exceeds the size cap of {limit} bytes (needs {needed})")]
    TooLarge { limit: u64, needed: u64 },
    #[error("download size mismatch: expected {expected} bytes, got {actual}")]
    SizeMismatch { expected: u64, actual: u64 },
    #[error("MD5 mismatch: expected {expected}, got {actual}")]
    Md5Mismatch { expected: String, actual: String },
    #[error("SHA-256 mismatch: expected {expected}, got {actual}")]
    Sha256Mismatch { expected: String, actual: String },
    #[error("manifest signature invalid: {0}")]
    SignatureInvalid(String),
    #[error("insecure plain-HTTP downgrade rejected: {0}")]
    InsecureHttpRejected(String),
    #[error("explicit user consent required: {0}")]
    ConsentRequired(String),
    #[error("the `http` feature is disabled; enable it or inject a Fetcher")]
    HttpDisabled,
    #[error("unsupported update URL: {0}")]
    UnsupportedUrl(String),
    #[error("staging failed: {0}")]
    Staging(String),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, UpdaterError>;

impl UpdaterError {
    pub fn io(path: impl AsRef<Path>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.as_ref().display().to_string(),
            source,
        }
    }
}

impl From<std::io::Error> for UpdaterError {
    fn from(value: std::io::Error) -> Self {
        Self::Io {
            path: "<unknown>".into(),
            source: value,
        }
    }
}

impl From<asc_core::AscError> for UpdaterError {
    fn from(value: asc_core::AscError) -> Self {
        match value {
            asc_core::AscError::Io { path, source } => Self::Io { path, source },
            other => Self::Other(other.to_string()),
        }
    }
}
