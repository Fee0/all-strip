use thiserror::Error;

/// Errors returned by all-strip-core.
#[derive(Debug, Error)]
pub enum Error {
    /// The input is not an ELF, PE or Mach-O file, or uses a variant all-strip does not handle.
    #[error("unsupported input: {0}")]
    Unsupported(String),
    /// The input claims to be a supported format but its structures are inconsistent.
    #[error("malformed {format}: {msg}")]
    Malformed { format: &'static str, msg: String },
    /// A structure of the input points past the end of the file.
    #[error("malformed input: {len} bytes at offset {off:#x} lie past the end ({total:#x})")]
    OutOfBounds {
        off: usize,
        len: usize,
        total: usize,
    },
    /// A pass id or pattern given in the configuration matched no pass.
    #[error("unknown pass or pattern `{0}` (see --list-passes)")]
    UnknownPass(String),
    /// A pass mode was given that the pass does not offer.
    #[error("invalid mode `{mode}` for pass `{pass}` (expected one of: {expected})")]
    InvalidMode {
        pass: String,
        mode: String,
        expected: String,
    },
    /// A configuration value was invalid.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// The stripped output failed the post-strip safety checks; nothing should be written.
    #[error("output failed validation: {0}")]
    Validation(String),
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn malformed(format: &'static str, msg: impl Into<String>) -> Error {
    Error::Malformed {
        format,
        msg: msg.into(),
    }
}
