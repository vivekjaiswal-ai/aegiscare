use std::fmt;

/// Errors shared across the ASC-RS workspace.
#[derive(Debug, thiserror::Error)]
pub enum AscError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("configuration error: {0}")]
    Config(String),
    #[error("database error: {0}")]
    Database(String),
    #[error("unsupported on this platform: {0}")]
    Unsupported(String),
    #[error("permission denied: {0}")]
    Permission(String),
    #[error("invalid data: {0}")]
    InvalidData(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("scan module failed: {0}")]
    Scan(String),
    #[error("fix failed: {0}")]
    Fix(String),
    #[error("IPC error: {0}")]
    Ipc(String),
    #[error("license error: {0}")]
    License(String),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, AscError>;

impl AscError {
    pub fn io(path: impl AsRef<std::path::Path>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.as_ref().display().to_string(),
            source,
        }
    }
}

impl From<std::io::Error> for AscError {
    fn from(value: std::io::Error) -> Self {
        Self::Io {
            path: "<unknown>".into(),
            source: value,
        }
    }
}

/// Helper for `Result<T, E>` where `E: Display`, used by FFI-ish shims.
pub fn display_err<E: fmt::Display>(e: E) -> AscError {
    AscError::Other(e.to_string())
}
