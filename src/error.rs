//! Error type shared by the library (file formats, crypto, I/O).

use thiserror::Error;

/// Everything that can go wrong when reading or writing databases and key files.
/// The messages are shown to the user as they are.
#[derive(Debug, Error)]
pub enum Error {
    /// Wrong password or key file (or the file is damaged so that it can't be decrypted).
    #[error("Invalid credentials were provided, please try again.\nIf this reoccurs, then your database file may be corrupt.")]
    InvalidKey,
    /// The file isn't a KeePass database.
    #[error("Not a KeePass database.")]
    NotKdbx,
    /// The file is a KeePass 1 database, which can only be imported.
    #[error("The selected file is an old KeePass 1 database (.kdb). Use \"Database → Import → KeePass 1 database\" to import it.")]
    Kdb1,
    /// A KDBX version newer than 4.1.
    #[error("Unsupported KeePass 2 database version.")]
    UnsupportedVersion,
    /// The file is damaged or has invalid content.
    #[error("Database file is corrupt: {0}")]
    Format(String),
    /// The KDBX 4 header or a data block failed authentication.
    #[error("HMAC mismatch – the database file is corrupt or has been tampered with")]
    HmacMismatch,
    /// A cryptographic operation failed.
    #[error("Cryptographic error: {0}")]
    Crypto(String),
    /// The inner XML is malformed.
    #[error("XML error: {0}")]
    Xml(String),
    /// The key file can't be read or used.
    #[error("Key file error: {0}")]
    KeyFile(String),
    /// A file system error.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// Anything else.
    #[error("{0}")]
    Other(String),
}

/// Result type of the library.
pub type Result<T> = std::result::Result<T, Error>;

impl From<quick_xml::Error> for Error {
    fn from(e: quick_xml::Error) -> Self {
        Error::Xml(e.to_string())
    }
}
