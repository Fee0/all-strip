use thiserror::Error;

/// Errors returned by all-strip-core.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// The input is not an ELF, PE, Mach-O or WebAssembly file, or uses a variant all-strip does
    /// not handle.
    #[error("unsupported input: {0}")]
    Unsupported(String),
    /// The input claims to be a supported format but its structures are inconsistent.
    #[error("malformed {format}: {msg}")]
    Malformed {
        /// The format the input claims to be, such as `ELF`.
        format: &'static str,
        /// What is inconsistent.
        msg: String,
    },
    /// A structure of the input points past the end of the file.
    #[error("malformed input: {len} bytes at offset {off:#x} lie past the end ({total:#x})")]
    OutOfBounds {
        /// Where the structure starts.
        off: usize,
        /// Its length in bytes.
        len: usize,
        /// The size of the file.
        total: usize,
    },
    /// A pass id or pattern given in the configuration matched no pass.
    #[error("unknown pass or pattern `{0}`")]
    UnknownPass(String),
    /// A pass mode was given that the pass does not offer.
    #[error("invalid mode `{mode}` for pass `{pass}` (expected one of: {expected})")]
    InvalidMode {
        /// The pass id.
        pass: String,
        /// The mode given.
        mode: String,
        /// The modes the pass offers, separated by commas, or a note that it has none.
        expected: String,
    },
    /// A configuration value was invalid.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// The stripped output failed the post-strip safety checks; nothing should be written.
    #[error("output failed validation: {0}")]
    Validation(String),
}

/// A `Result` whose error is [`Error`](enum@Error).
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn malformed(format: &'static str, msg: impl Into<String>) -> Error {
    Error::Malformed {
        format,
        msg: msg.into(),
    }
}
