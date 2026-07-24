use std::path::Path;
use thiserror::Error;

pub mod zip_crack;
pub mod sevenz_crack;
pub mod rar5_crack;

pub use zip_crack::ZipCracker;
pub use sevenz_crack::SevenZCracker;
pub use rar5_crack::Rar5Cracker;

/// Supported key derivation function types
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum KdfType {
    /// PBKDF2-HMAC-SHA1 (ZIP AES)
    Pbkdf2HmacSha1,
    /// PBKDF2-HMAC-SHA256 (RAR5)
    Pbkdf2HmacSha256,
    /// Iterated SHA-256 (7z)
    Sha256Iterated,
}

/// Cryptography parameters extracted from an archive header.
/// All formats unify into this struct after parsing.
#[derive(Debug, Clone)]
pub struct CryptoParams {
    /// Salt value from the archive header
    pub salt: Vec<u8>,
    /// AES initialization vector
    pub iv: Vec<u8>,
    /// First block of encrypted data used for password verification
    pub verification_block: Vec<u8>,
    /// Expected plaintext after decrypting verification_block (or a hash to compare)
    pub expected_check: Vec<u8>,
    /// Number of KDF iterations
    pub iterations: u32,
    /// Which KDF algorithm to use
    pub kdf: KdfType,
}

/// Supported archive formats
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Zip,
    SevenZ,
    Rar5,
}

#[derive(Error, Debug)]
pub enum FormatError {
    #[error("unsupported or unrecognized archive format")]
    UnsupportedFormat,
    #[error("archive is not encrypted")]
    NotEncrypted,
    #[error("failed to parse archive header: {0}")]
    ParseError(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

/// Trait that each archive format must implement for cracking support.
pub trait ArchiveCracker: Send + Sync {
    /// Human-readable format name (e.g. "7z", "ZIP AES", "RAR5")
    fn format_name(&self) -> &'static str;

    /// Extract encryption parameters from the archive header.
    /// No password is needed — this just reads metadata.
    fn parse_crypto_params(&self, path: &Path) -> Result<CryptoParams, FormatError>;

    /// Fast password verification against the extracted params.
    /// Called in the hot loop; should not do I/O.
    fn try_password(&self, params: &CryptoParams, password: &[u8]) -> bool;

    /// Full extraction using the confirmed password.
    /// Called only once after `try_password` succeeds.
    fn extract(&self, path: &Path, password: &str, output_dir: &Path)
        -> Result<(), FormatError>;
}

/// Detect archive format by reading magic bytes from the file header.
pub fn detect_format(path: &Path) -> Result<(Format, String), FormatError> {
    use std::fs::File;
    use std::io::Read;

    let mut file = File::open(path)?;
    let mut header = [0u8; 16];
    let n = file.read(&mut header)?;
    if n < 8 {
        return Err(FormatError::UnsupportedFormat);
    }

    // 7z: 37 7A BC AF 27 1C
    if header[..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        return Ok((Format::SevenZ, "7z".into()));
    }

    // RAR5: 52 61 72 21 1A 07 01 00
    if header[..8] == [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00] {
        return Ok((Format::Rar5, "RAR5".into()));
    }

    // ZIP: 50 4B 03 04 or 50 4B 05 06 (empty) or 50 4B 07 08 (spanned)
    if header[..4] == [0x50, 0x4B, 0x03, 0x04]
        || header[..4] == [0x50, 0x4B, 0x05, 0x06]
    {
        return Ok((Format::Zip, "ZIP".into()));
    }

    Err(FormatError::UnsupportedFormat)
}
