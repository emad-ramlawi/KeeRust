//! Error type shared by the library (file formats, crypto, I/O).

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Invalid credentials were provided, please try again.\nIf this reoccurs, then your database file may be corrupt.")]
    InvalidKey,
    #[error("Not a KeePass database.")]
    NotKdbx,
    #[error("The selected file is an old KeePass 1 database (.kdb). Use \"Database → Import → KeePass 1 database\" to import it.")]
    Kdb1,
    #[error("Unsupported KeePass 2 database version.")]
    UnsupportedVersion,
    #[error("Database file is corrupt: {0}")]
    Format(String),
    #[error("HMAC mismatch – the database file is corrupt or has been tampered with")]
    HmacMismatch,
    #[error("Cryptographic error: {0}")]
    Crypto(String),
    #[error("XML error: {0}")]
    Xml(String),
    #[error("Key file error: {0}")]
    KeyFile(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<quick_xml::Error> for Error {
    fn from(e: quick_xml::Error) -> Self {
        Error::Xml(e.to_string())
    }
}
