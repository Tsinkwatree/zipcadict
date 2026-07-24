//! 7z AES-256 cracker.
//!
//! Strategy:
//!   1. parse_crypto_params: load entire file into memory (stored in CryptoParams)
//!   2. try_password: re-open a Cursor<&[u8]> via sevenz-rust per attempt
//!   3. extract: use sevenz-rust decompress_file with confirmed password

use super::{ArchiveCracker, CryptoParams, FormatError, KdfType};
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;

/// 7z AES-256 cracker.
///
/// Key derivation: iterated SHA-256 with salt from the 7z header.
/// AES-256-CBC decryption of the EncodedHeader for verification.
pub struct SevenZCracker;

// ── Helper: try to open a 7z stream with a password ────────────

fn try_open_7z_inner(data: &[u8], password: &str) -> bool {
    use sevenz_rust::SevenZReader;
    use std::io::Read;

    let cursor = Cursor::new(data);
    let len = data.len() as u64;
    let pw: sevenz_rust::Password = password.into();

    let mut reader = match SevenZReader::new(cursor, len, pw) {
        Ok(r) => r,
        Err(_) => return false,
    };

    // For 7z with unencrypted filenames, new() succeeds regardless
    // of password correctness. We must actually decompress entries
    // to verify. Read a few bytes from each entry — a wrong password
    // will fail immediately at the LZMA decoder level.
    let mut verified = false;
    let result = reader.for_each_entries(|_entry, entry_reader| {
        let mut buf = [0u8; 64];
        match entry_reader.read(&mut buf) {
            Ok(0) => Ok(true), // empty entry, skip
            Ok(_) => {
                verified = true;
                Ok(false) // valid data read, password confirmed
            }
            Err(_) => Err(sevenz_rust::Error::io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decompression verification failed",
            ))),
        }
    });

    result.is_ok() && verified
}

// ── Helper: extract a 7z file ──────────────────────────────────

fn extract_7z_inner(path: &Path, output_dir: &Path, password: &str) -> Result<(), FormatError> {
    let pw: sevenz_rust::Password = password.into();
    sevenz_rust::decompress_file_with_password(path, output_dir, pw)
        .map_err(|e| FormatError::Other(format!("7z 解压失败: {}", e)))
}

// ── ArchiveCracker impl ────────────────────────────────────────

impl ArchiveCracker for SevenZCracker {
    fn format_name(&self) -> &'static str {
        "7z"
    }

    fn parse_crypto_params(&self, path: &Path) -> Result<CryptoParams, FormatError> {
        // For 7z, we can't extract crypto params without the password.
        // Instead, we load the entire file into memory so try_password
        // can re-open it via Cursor for each password attempt.
        let mut file = File::open(path)?;
        let mut data = Vec::new();
        file.read_to_end(&mut data).map_err(FormatError::Io)?;

        let file_size = data.len();
        tracing::info!("7z 文件已加载到内存: {} bytes ({:.1} KB)", file_size, file_size as f64 / 1024.0);

        Ok(CryptoParams {
            salt: vec![],
            iv: vec![],
            // Store raw file bytes here for try_password
            verification_block: data,
            expected_check: vec![],
            iterations: 0,
            kdf: KdfType::Sha256Iterated,
        })
    }

    fn try_password(&self, params: &CryptoParams, password: &[u8]) -> bool {
        // Convert password bytes to &str (7z passwords are UTF-16LE encoded
        // internally, but sevenz-rust handles that for us)
        let password_str = match std::str::from_utf8(password) {
            Ok(s) => s,
            Err(_) => return false,
        };

        let data = &params.verification_block;
        if data.is_empty() {
            return false;
        }

        try_open_7z_inner(data, password_str)
    }

    fn extract(
        &self,
        path: &Path,
        password: &str,
        output_dir: &Path,
    ) -> Result<(), FormatError> {
        tracing::info!("解压 7z: {} -> {}", path.display(), output_dir.display());

        std::fs::create_dir_all(output_dir)?;
        extract_7z_inner(path, output_dir, password)?;

        // List extracted files
        if let Ok(entries) = std::fs::read_dir(output_dir) {
            for entry in entries.flatten() {
                tracing::info!("  解压出: {}", entry.path().display());
            }
        }

        Ok(())
    }
}

// ── Tests ─────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_crypto_params_lzma() {
        let cracker = SevenZCracker;
        let params = cracker
            .parse_crypto_params(Path::new("zipper_file/zipper_7z_LZMA_512_文件名加密.7z"))
            .expect("parse should succeed");
        assert_eq!(params.kdf, KdfType::Sha256Iterated);
        assert!(!params.verification_block.is_empty(), "file data should be loaded");
    }

    #[test]
    fn test_parse_crypto_params_lzma2() {
        let cracker = SevenZCracker;
        let params = cracker
            .parse_crypto_params(Path::new("zipper_file/zipper_7z_LZMA2_512_文件名加密.7z"))
            .expect("parse should succeed");
        assert_eq!(params.kdf, KdfType::Sha256Iterated);
        assert!(!params.verification_block.is_empty());
    }

    #[test]
    fn test_try_password_correct_lzma() {
        let cracker = SevenZCracker;
        let params = cracker
            .parse_crypto_params(Path::new("zipper_file/zipper_7z_LZMA_512_文件名加密.7z"))
            .expect("parse should succeed");

        assert!(
            cracker.try_password(&params, b"zipperPassword@123456"),
            "正确密码应通过验证 (LZMA)"
        );
    }

    #[test]
    fn test_try_password_correct_lzma2() {
        let cracker = SevenZCracker;
        let params = cracker
            .parse_crypto_params(Path::new("zipper_file/zipper_7z_LZMA2_512_文件名加密.7z"))
            .expect("parse should succeed");

        assert!(
            cracker.try_password(&params, b"zipperPassword@123456"),
            "正确密码应通过验证 (LZMA2)"
        );
    }

    #[test]
    fn test_try_password_wrong() {
        let cracker = SevenZCracker;
        let params = cracker
            .parse_crypto_params(Path::new("zipper_file/zipper_7z_LZMA_512_文件名加密.7z"))
            .expect("parse should succeed");

        assert!(
            !cracker.try_password(&params, b"wrongpassword"),
            "错误密码不应通过验证"
        );
        assert!(
            !cracker.try_password(&params, b""),
            "空密码不应通过验证"
        );
    }

    #[test]
    fn test_extract_lzma() {
        let cracker = SevenZCracker;
        let output_dir = tempfile::tempdir().expect("tempdir should be created");
        let path = Path::new("zipper_file/zipper_7z_LZMA_512_文件名加密.7z");

        cracker
            .extract(path, "zipperPassword@123456", output_dir.path())
            .expect("extract should succeed");

        let answer_path = output_dir.path().join("answer.jpg");
        assert!(answer_path.exists(), "answer.jpg 应该被解压出来 (LZMA)");
        let metadata = std::fs::metadata(&answer_path).unwrap();
        assert!(metadata.len() > 0, "解压文件不应为空");
    }

    #[test]
    fn test_extract_lzma2() {
        let cracker = SevenZCracker;
        let output_dir = tempfile::tempdir().expect("tempdir should be created");
        let path = Path::new("zipper_file/zipper_7z_LZMA2_512_文件名加密.7z");

        cracker
            .extract(path, "zipperPassword@123456", output_dir.path())
            .expect("extract should succeed");

        let answer_path = output_dir.path().join("answer.jpg");
        assert!(answer_path.exists(), "answer.jpg 应该被解压出来 (LZMA2)");
        let metadata = std::fs::metadata(&answer_path).unwrap();
        assert!(metadata.len() > 0, "解压文件不应为空");
    }
}
