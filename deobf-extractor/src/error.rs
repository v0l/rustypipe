/// Error from the video downloader
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum DeobfExtractionError {
    #[error("JS parsing error:\n{0}")]
    Parsing(String),
    #[error("{0} not found")]
    NotFound(&'static str),
}
