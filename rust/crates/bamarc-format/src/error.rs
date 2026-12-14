//! Error types for the ziplib library.
use core::fmt;
/// Result type used throughout the library.
pub type Result<T> = core::result::Result<T, Error>;
/// All errors returned by `ziplib`.
#[derive(Debug)]
pub enum Error {
    /// I/O error from the underlying reader/writer.
    Io(std::io::Error),
    /// Unsupported or unrecognized format.
    UnsupportedFormat(&'static str),
    /// Format detection failed for the supplied input.
    FormatDetection,
    /// Invalid header / signature.
    InvalidHeader(&'static str),
    /// Unexpected end of input.
    UnexpectedEof { expected: usize, actual: usize },
    /// CRC mismatch on extract.
    Crc32Mismatch {
        entry: String,
        expected: u32,
        actual: u32,
    },
    /// Password required for decryption.
    PasswordRequired,
    /// Password incorrect.
    PasswordIncorrect,
    /// Unsupported encryption method.
    UnsupportedEncryption(&'static str),
    /// Unsupported compression method.
    UnsupportedCompression(String),
    /// ZipCrypto validation tag mismatch.
    ZipCryptoValidation,
    /// AES MAC mismatch.
    AesAuthentication,
    /// LEA tag mismatch.
    LeaAuthentication,
    /// Archive is corrupted or otherwise invalid.
    Corrupted(&'static str),
    /// Compression / decompression failure.
    Codec {
        codec: &'static str,
        message: String,
    },
    /// Operation is not allowed in the current state.
    InvalidState(&'static str),
    /// Invalid argument.
    InvalidArgument(String),
    /// Feature not compiled in.
    FeatureDisabled(&'static str),
    /// Unsupported ZIP compression method code.
    UnsupportedZipMethod(u16),
    /// Split volume error.
    SplitVolume(String),
    /// Conversion failure.
    Conversion(String),
    /// Custom error message.
    Other(String),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::UnsupportedFormat(s) => write!(f, "unsupported format: {s}"),
            Error::FormatDetection => write!(f, "could not detect format from input"),
            Error::InvalidHeader(s) => write!(f, "invalid header: {s}"),
            Error::UnexpectedEof { expected, actual } => {
                write!(f, "unexpected end of input (expected {expected} bytes, got {actual})")
            }
            Error::Crc32Mismatch { entry, expected, actual } => {
                write!(f, "crc32 mismatch for {entry} (expected {expected:#010x}, got {actual:#010x})")
            }
            Error::PasswordRequired => write!(f, "password required for encrypted entry"),
            Error::PasswordIncorrect => write!(f, "password is incorrect"),
            Error::UnsupportedEncryption(s) => write!(f, "unsupported encryption method: {s:?}"),
            Error::UnsupportedCompression(s) => write!(f, "unsupported compression method: {s}"),
            Error::ZipCryptoValidation => write!(f, "zipcrypto validation tag mismatch"),
            Error::AesAuthentication => write!(f, "aes authentication failed"),
            Error::LeaAuthentication => write!(f, "lea authentication tag mismatch"),
            Error::Corrupted(s) => write!(f, "archive corrupted: {s}"),
            Error::Codec { codec, message } => write!(f, "codec failure ({codec}): {message}"),
            Error::InvalidState(s) => write!(f, "invalid state: {s}"),
            Error::InvalidArgument(s) => write!(f, "invalid argument: {s}"),
            Error::FeatureDisabled(s) => write!(f, "feature not enabled: {s}"),
            Error::UnsupportedZipMethod(code) => write!(f, "unsupported zip method code: {code}"),
            Error::SplitVolume(s) => write!(f, "split volume: {s}"),
            Error::Conversion(s) => write!(f, "conversion: {s}"),
            Error::Other(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl Error {
    pub fn other<S: fmt::Display>(msg: S) -> Self {
        Error::Other(msg.to_string())
    }
    pub fn invalid_state(s: &'static str) -> Self {
        Error::InvalidState(s)
    }
    pub fn unsupported_format(s: &'static str) -> Self {
        Error::UnsupportedFormat(s)
    }
    pub fn invalid_argument<S: Into<String>>(s: S) -> Self {
        Error::InvalidArgument(s.into())
    }
    pub fn invalid_header(s: &'static str) -> Self {
        Error::InvalidHeader(s)
    }
    pub fn corrupted(s: &'static str) -> Self {
        Error::Corrupted(s)
    }
    pub fn codec(codec: &'static str, msg: impl fmt::Display) -> Self {
        Error::Codec {
            codec,
            message: msg.to_string(),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<core::num::TryFromIntError> for Error {
    fn from(e: core::num::TryFromIntError) -> Self {
        Error::Conversion(e.to_string())
    }
}
impl From<core::str::Utf8Error> for Error {
    fn from(e: core::str::Utf8Error) -> Self {
        Error::Conversion(e.to_string())
    }
}
impl From<std::io::ErrorKind> for Error {
    fn from(kind: std::io::ErrorKind) -> Self {
        Error::Io(std::io::Error::from(kind))
    }
}
impl From<std::string::FromUtf8Error> for Error {
    fn from(e: std::string::FromUtf8Error) -> Self {
        Error::Conversion(e.to_string())
    }
}
