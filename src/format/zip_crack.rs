//! ZIP AES-256 cracker.
//!
//! Supports WinZip AES encryption (AES-128/192/256).
//! Key derivation: PBKDF2-HMAC-SHA1 with 1000 iterations by default.
//! Cipher mode: AES-CTR (counter starts at 1).

use super::{ArchiveCracker, CryptoParams, FormatError, KdfType};
use sha1::Sha1;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

// ── WinZip AES constants ──────────────────────────────────────

/// Extra field ID for WinZip AES encryption
const AES_EXTRA_ID: u16 = 0x9901;

/// Default PBKDF2 iteration count for WinZip AES
const PBKDF2_ITERATIONS: u32 = 1000;

/// HMAC-SHA1 authentication code length (truncated to 10 bytes)
const AUTH_CODE_LEN: usize = 10;

// ── Helper: byte-to-u16 LE conversion ─────────────────────────

#[inline]
fn u16_from_le(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([buf[offset], buf[offset + 1]])
}

#[inline]
#[allow(dead_code)]
fn u32_from_le(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]])
}

// ── AES info extracted from ZIP header ────────────────────────

struct AesInfo {
    strength: u8,          // 1=AES-128, 2=AES-192, 3=AES-256
    salt: Vec<u8>,
    verification_value: [u8; 2],
}

impl AesInfo {
    fn salt_len(&self) -> usize {
        match self.strength {
            1 => 8,
            2 => 12,
            3 => 16,
            _ => 16,
        }
    }

    fn key_len(&self) -> usize {
        match self.strength {
            1 => 16,
            2 => 24,
            3 => 32,
            _ => 32,
        }
    }

    /// Total bytes to derive from PBKDF2: key + 2 (verifier) + 10 (auth code)
    fn derived_len(&self) -> usize {
        self.key_len() + 2 + AUTH_CODE_LEN
    }
}

// ── Public struct ─────────────────────────────────────────────

/// ZIP AES cracker.
///
/// Parses the local file header to extract WinZip AES encryption parameters,
/// then uses PBKDF2-HMAC-SHA1 + AES-CTR for password verification.
pub struct ZipCracker;

// ── Format parsing ────────────────────────────────────────────

impl ZipCracker {
    /// Parse the ZIP local file header and extract AES encryption info.
    ///
    /// Returns an `AesInfo` with salt, verification value, and AES strength,
    /// or an error if the file is not a valid encrypted ZIP.
    fn parse_aes_info(path: &Path) -> Result<AesInfo, FormatError> {
        let mut file = File::open(path)?;
        let _file_len = file.metadata()?.len();

        // ── Read local file header (minimum 30 bytes) ──────────
        let mut header_buf = vec![0u8; 256];
        let n = file.read(&mut header_buf)?;
        if n < 30 {
            return Err(FormatError::ParseError("文件太小，不是有效的 ZIP 格式".into()));
        }

        // Check signature: "PK\x03\x04"
        if &header_buf[..4] != b"PK\x03\x04" {
            return Err(FormatError::ParseError(
                "未找到 ZIP local file header 魔数 (PK\x03\x04)".into(),
            ));
        }

        let general_purpose = u16_from_le(&header_buf, 6);
        let compression_method = u16_from_le(&header_buf, 8);

        // Bit 0 must be set for encrypted archive
        if general_purpose & 0x0001 == 0 {
            return Err(FormatError::NotEncrypted);
        }

        // Compression method 99 = WinZip AES
        if compression_method != 99 {
            return Err(FormatError::ParseError(format!(
                "不支持的加密方式: 压缩方法 0x{:04X}，仅支持 WinZip AES (0x0063)",
                compression_method
            )));
        }

        // File name length and extra field length
        let filename_len = u16_from_le(&header_buf, 26) as usize;
        let extra_len = u16_from_le(&header_buf, 28) as usize;

        let extra_offset = 30 + filename_len;
        if extra_offset + extra_len > n {
            return Err(FormatError::ParseError(
                "extra field 超出读取范围".into(),
            ));
        }

        // ── Parse extra field for WinZip AES (0x9901) ─────────
        let extra_data = &header_buf[extra_offset..extra_offset + extra_len];
        let mut aes_strength: Option<u8> = None;
        let mut extra_pos = 0;

        while extra_pos + 4 <= extra_data.len() {
            let eid = u16_from_le(extra_data, extra_pos);
            let edata_size = u16_from_le(extra_data, extra_pos + 2) as usize;
            extra_pos += 4;

            if extra_pos + edata_size > extra_data.len() {
                break;
            }

            if eid == AES_EXTRA_ID && edata_size >= 7 {
                // Format: version(2) | vendor(2) | strength(1) | actual_compression(2)
                let _version = u16_from_le(extra_data, extra_pos);
                let vendor = std::str::from_utf8(&extra_data[extra_pos + 2..extra_pos + 4])
                    .unwrap_or("??");
                aes_strength = Some(extra_data[extra_pos + 4]);
                let _actual_compression = u16_from_le(extra_data, extra_pos + 5);

                tracing::debug!(
                    "WinZip AES: version={}, vendor={}, strength={}, actual_compression=0x{:04X}",
                    _version,
                    vendor,
                    extra_data[extra_pos + 4],
                    _actual_compression
                );
            }

            extra_pos += edata_size;
        }

        let strength = aes_strength.ok_or_else(|| {
            FormatError::ParseError("未找到 WinZip AES extra field (0x9901)".into())
        })?;

        if strength < 1 || strength > 3 {
            return Err(FormatError::ParseError(format!(
                "不支持的 AES 强度: {} (仅支持 1=128, 2=192, 3=256)",
                strength
            )));
        }

        let info = AesInfo {
            strength,
            salt: vec![],
            verification_value: [0u8; 2],
        };
        let salt_len = info.salt_len();

        // ── Read salt + verification value ─────────────────────
        // After the local file header, the file data starts with:
        //   salt (8/12/16 bytes) | verification_value (2 bytes) | encrypted content
        let data_offset = (30 + filename_len + extra_len) as u64;
        let mut crypto_data = vec![0u8; salt_len + 2 + 32];
        file.seek(SeekFrom::Start(data_offset))?;
        let crypto_n = file.read(&mut crypto_data)?;

        if crypto_n < salt_len + 2 {
            return Err(FormatError::ParseError(format!(
                "加密数据不足: 预期 {} bytes, 实际 {} bytes",
                salt_len + 2,
                crypto_n
            )));
        }

        let salt = crypto_data[..salt_len].to_vec();
        let verification_value = [crypto_data[salt_len], crypto_data[salt_len + 1]];

        Ok(AesInfo {
            strength,
            salt,
            verification_value,
        })
    }
}

// ── ArchiveCracker trait implementation ───────────────────────

impl ArchiveCracker for ZipCracker {
    fn format_name(&self) -> &'static str {
        "ZIP AES"
    }

    fn parse_crypto_params(&self, path: &Path) -> Result<CryptoParams, FormatError> {
        let info = Self::parse_aes_info(path)?;

        tracing::info!(
            "ZIP AES-{} 加密: salt={} ({}B), verification={:02x?}",
            info.key_len() * 8,
            hex::encode(&info.salt),
            info.salt.len(),
            info.verification_value,
        );

        Ok(CryptoParams {
            salt: info.salt.clone(),
            // ZIP AES uses CTR mode, not CBC. The IV field is repurposed
            // to store auxiliary data for the verifier.
            iv: vec![], // unused for ZIP AES (counter mode starts at 1)
            verification_block: info.verification_value.to_vec(),
            // expected_check is empty — the expected value is derived from PBKDF2
            expected_check: vec![],
            iterations: PBKDF2_ITERATIONS,
            kdf: KdfType::Pbkdf2HmacSha1,
        })
    }

    /// Verify a password against WinZip AES encryption.
    ///
    /// Verification scheme (per official WinZip AES spec v1.04, §III.C):
    ///
    /// 1. PBKDF2-HMAC-SHA1(password, salt, 1000) produces derived_bytes.
    ///    Total length = 2 * key_len + 2 (WinZip convention).
    /// 2. Encryption key = derived_bytes[0         .. key_len]
    /// 3. Auth key       = derived_bytes[key_len   .. 2*key_len]
    /// 4. Password verif = derived_bytes[2*key_len .. 2*key_len+2] (LAST 2 bytes)
    ///
    /// The 2-byte password verification value is stored **in plaintext**
    /// after the salt in the file data. No AES-CTR is applied to it.
    /// We simply compare the PBKDF2-derived verifier against the stored value.
    fn try_password(&self, params: &CryptoParams, password: &[u8]) -> bool {
        let key_len = match params.salt.len() {
            8 => 16,   // AES-128
            12 => 24,  // AES-192
            16 => 32,  // AES-256
            _ => return false,
        };

        // Per spec: derived_len = 2 * key_len + 2
        let derived_len = 2 * key_len + 2;

        // 1. PBKDF2-HMAC-SHA1(password, salt, 1000)
        let mut derived = vec![0u8; derived_len];
        pbkdf2::pbkdf2_hmac::<Sha1>(
            password,
            &params.salt,
            PBKDF2_ITERATIONS,
            &mut derived,
        );

        // 2. Password verifier is the LAST 2 bytes of derived output
        let expected_verifier = u16_from_le(&derived, 2 * key_len);

        // 3. Compare directly with stored plaintext verifier
        let stored_verifier = if params.verification_block.len() >= 2 {
            u16_from_le(&params.verification_block, 0)
        } else {
            return false;
        };

        expected_verifier == stored_verifier
    }

    fn extract(
        &self,
        path: &Path,
        password: &str,
        output_dir: &Path,
    ) -> Result<(), FormatError> {
        use std::io::BufReader;

        let file = File::open(path)?;
        let reader = BufReader::new(file);

        let mut archive = zip::ZipArchive::new(reader)
            .map_err(|e| FormatError::ParseError(format!("无法解析 ZIP 归档: {}", e)))?;

        for i in 0..archive.len() {
            let mut entry = archive
                .by_index_decrypt(i, password.as_bytes())
                .map_err(|e| {
                    FormatError::Other(format!(
                        "文件索引 {} 解密失败 (密码可能不正确): {}",
                        i, e
                    ))
                })?;

            let out_path = output_dir.join(entry.name());
            if entry.name().ends_with('/') {
                // Directory entry
                std::fs::create_dir_all(&out_path)?;
            } else {
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut outfile = File::create(&out_path)?;
                std::io::copy(&mut entry, &mut outfile)?;
                tracing::info!("解压: {} -> {}", entry.name(), out_path.display());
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
    fn test_parse_aes_info_defalte() {
        let path = Path::new("zipper_file/zipper_zip_Deflate_AES256.zip");
        let info = ZipCracker::parse_aes_info(path).expect("parse should succeed");
        assert_eq!(info.strength, 3, "应为 AES-256");
        assert_eq!(info.salt.len(), 16, "AES-256 salt 应为 16 bytes");
        assert_eq!(info.key_len(), 32);
    }

    #[test]
    fn test_parse_aes_info_xz() {
        let path = Path::new("zipper_file/zipper_zip_XZ_AES256.zip");
        let info = ZipCracker::parse_aes_info(path).expect("parse should succeed");
        assert_eq!(info.strength, 3, "应为 AES-256");
        assert_eq!(info.salt.len(), 16, "AES-256 salt 应为 16 bytes");
    }

    #[test]
    fn test_parse_crypto_params() {
        let cracker = ZipCracker;
        let params = cracker
            .parse_crypto_params(Path::new("zipper_file/zipper_zip_Deflate_AES256.zip"))
            .expect("parse should succeed");

        assert_eq!(params.kdf, KdfType::Pbkdf2HmacSha1);
        assert_eq!(params.iterations, 1000);
        assert_eq!(params.salt.len(), 16);
        assert_eq!(params.verification_block.len(), 2);
    }

    #[test]
    fn test_try_password_correct() {
        let cracker = ZipCracker;
        let params = cracker
            .parse_crypto_params(Path::new("zipper_file/zipper_zip_Deflate_AES256.zip"))
            .expect("parse should succeed");

        // The known password (discovered via test_discover_password)
        assert!(
            cracker.try_password(&params, b"zipperPassword@123456"),
            "正确密码应通过验证"
        );
    }

    #[test]
    fn test_try_password_wrong() {
        let cracker = ZipCracker;
        let params = cracker
            .parse_crypto_params(Path::new("zipper_file/zipper_zip_Deflate_AES256.zip"))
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
    fn test_extract_zip() {
        let cracker = ZipCracker;
        let output_dir = tempfile::tempdir().expect("tempdir should be created");
        let path = Path::new("zipper_file/zipper_zip_Deflate_AES256.zip");

        cracker
            .extract(path, "zipperPassword@123456", output_dir.path())
            .expect("extract should succeed");

        // Verify the extracted file exists
        let answer_path = output_dir.path().join("answer.jpg");
        assert!(answer_path.exists(), "answer.jpg 应该被解压出来");
        let metadata = std::fs::metadata(&answer_path).unwrap();
        assert!(metadata.len() > 0, "解压文件不应为空");
    }

    #[test]
    fn test_extract_zip_xz() {
        let cracker = ZipCracker;
        let output_dir = tempfile::tempdir().expect("tempdir should be created");
        let path = Path::new("zipper_file/zipper_zip_XZ_AES256.zip");

        cracker
            .extract(path, "zipperPassword@123456", output_dir.path())
            .expect("extract should succeed");

        let answer_path = output_dir.path().join("answer.jpg");
        assert!(answer_path.exists(), "answer.jpg 应该被解压出来");
        assert!(std::fs::metadata(&answer_path).unwrap().len() > 0);
    }
}
