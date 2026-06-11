use std::borrow::Cow;

/// Error from
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum DeobfExtractionError {
    #[error("JS parsing error:\n{0}")]
    Parsing(String),
    #[error("{0} not found")]
    NotFound(&'static str),
}

/// Error that occurred during the initialization
/// or use of the YouTube URL signature deobfuscator.
#[derive(thiserror::Error, Debug)]
pub enum DeobfuscationError {
    /// Error during JavaScript execution
    #[error("js execution error: {0}")]
    JavaScript(#[from] rquickjs::Error),
    /// Unspecified error
    #[error("error: {0}")]
    Other(Cow<'static, str>),
}

impl From<rquickjs::CaughtError<'_>> for DeobfuscationError {
    fn from(value: rquickjs::CaughtError) -> Self {
        match value {
            rquickjs::CaughtError::Error(error) => DeobfuscationError::JavaScript(error),
            _ => DeobfuscationError::Other(value.to_string().into()),
        }
    }
}
