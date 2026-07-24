//! RAR5 cracker.
//!
//! RAR5 uses PBKDF2-HMAC-SHA256 with AES-256-CBC.
//! Password verification is via a two-step check value mechanism:
//!   1. Derive v2 = PBKDF2(password, salt, count + 32) → 32 bytes
//!   2. pwcheck = XOR-reduce v2 to 8 bytes
//!   3. Verify: pwcheck == checkValue[0:8] && SHA256(pwcheck)[:4] == checkValue[8:12]
//!
//! References:
//!   - RAR 5.0 technote: https://www.rarlab.com/technote.htm
//!   - unarcrypto.py by Laurent Clevy (reference implementation)

use super::{ArchiveCracker, CryptoParams, FormatError, KdfType};
use std::fs;
use std::path::Path;

/// RAR5 cracker using PBKDF2-HMAC-SHA256 password verification.
///
/// Extraction is delegated to the system's 7z.exe (or failing that,
/// returns the password for manual extraction).
pub struct Rar5Cracker;

// ── RAR5 format constants ──────────────────────────────────────

/// RAR5 archive signature
const RAR5_SIGNATURE: &[u8; 8] = b"Rar!\x1a\x07\x01\x00";

/// Header types we care about
const HEADER_TYPE_ENCRYPTION: u64 = 4; // Archive encryption header
const HEADER_TYPE_FILE: u64 = 2;       // File header

/// Header flags
const FLAG_EXTRA_AREA: u64 = 0x0001;
const FLAG_DATA_AREA: u64 = 0x0002;

/// Encryption record type in extra area
const EXTRA_TYPE_ENCRYPTION: u64 = 0x01;

// ── Variable-length integer (vint) encoding ────────────────────
//
// RAR5 uses a 7-bit-per-byte encoding: MSB=1 means more bytes follow.
// Values 0..127 fit in 1 byte, 128..16383 in 2 bytes, etc.

fn read_vint(data: &[u8], pos: &mut usize) -> Result<u64, FormatError> {
    let mut value: u64 = 0;
    let mut shift = 0;
    loop {
        if *pos >= data.len() {
            return Err(FormatError::ParseError(
                "unexpected end of data while reading vint".into(),
            ));
        }
        let byte = data[*pos];
        *pos += 1;
        value |= ((byte & 0x7F) as u64) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 63 {
            return Err(FormatError::ParseError("vint overflow (> 10 bytes)".into()));
        }
    }
    Ok(value)
}

fn read_u32_le(data: &[u8], pos: &mut usize) -> Result<u32, FormatError> {
    if *pos + 4 > data.len() {
        return Err(FormatError::ParseError(
            "unexpected end of data while reading u32".into(),
        ));
    }
    let bytes: [u8; 4] = data[*pos..*pos + 4].try_into().unwrap();
    *pos += 4;
    Ok(u32::from_le_bytes(bytes))
}

// ── RAR5 header parser ─────────────────────────────────────────

/// Parsed encryption parameters from a RAR5 header.
#[derive(Debug)]
struct Rar5EncryptionParams {
    salt: Vec<u8>,
    check_value: Vec<u8>,
    kdf_count: u8,
}

/// Walk RAR5 headers to find encryption parameters.
///
/// Tries the archive encryption header (type 4) first, then falls back
/// to scanning file headers (type 2) for file encryption records.
fn find_encryption_params(data: &[u8]) -> Result<Rar5EncryptionParams, FormatError> {
    if data.len() < 8 || &data[..8] != RAR5_SIGNATURE {
        return Err(FormatError::UnsupportedFormat);
    }

    let mut pos = 8; // skip signature

    // Phase 1: look for archive encryption header (type 4)
    let data_len = data.len();
    while pos + 4 <= data_len {
        // Remember header start (for CRC verification — we skip for now)
        let _crc = read_u32_le(data, &mut pos)?;
        let header_start = pos;
        let header_size = read_vint(data, &mut pos)? as usize;

        // Guard: header can't extend beyond file
        if header_start + header_size > data_len {
            return Err(FormatError::ParseError(format!(
                "header at offset {} extends beyond file (size={})",
                header_start - 4,
                header_size
            )));
        }

        let type_start = pos;
        let header_type = read_vint(data, &mut pos)?;
        let header_flags = read_vint(data, &mut pos)?;

        // Optional fields
        let extra_size = if header_flags & FLAG_EXTRA_AREA != 0 {
            read_vint(data, &mut pos)? as usize
        } else {
            0
        };
        let data_size = if header_flags & FLAG_DATA_AREA != 0 {
            read_vint(data, &mut pos)? as usize
        } else {
            0
        };

        // Header-specific data bounds
        let header_data_start = type_start;
        let header_data_end = header_data_start + header_size;

        // ── Try archive encryption header (type 4) ──────────────
        if header_type == HEADER_TYPE_ENCRYPTION {
            let mut inner = pos;
            // Encryption version (vint) — should be 0 for AES-256
            let _enc_version = read_vint(data, &mut inner)?;
            // Encryption flags (vint)
            let enc_flags = read_vint(data, &mut inner)?;
            // KDF count (1 byte) — log2 of PBKDF2 iterations
            if inner >= data_len {
                return Err(FormatError::ParseError(
                    "encryption header truncated (no KDF count)".into(),
                ));
            }
            let kdf_count = data[inner];
            inner += 1;
            // Salt: 16 bytes
            if inner + 16 > data_len || inner + 16 > header_data_end {
                return Err(FormatError::ParseError(
                    "encryption header truncated (no salt)".into(),
                ));
            }
            let salt = data[inner..inner + 16].to_vec();
            inner += 16;
            // Check value: 12 bytes (if flags & 0x0001)
            let check_value = if enc_flags & 0x0001 != 0 {
                if inner + 12 > data_len || inner + 12 > header_data_end {
                    return Err(FormatError::ParseError(
                        "encryption header truncated (no check value)".into(),
                    ));
                }
                data[inner..inner + 12].to_vec()
            } else {
                return Err(FormatError::ParseError(
                    "encryption header missing check value (flags don't indicate presence)".into(),
                ));
            };

            tracing::info!(
                "RAR5 加密头部: kdf_count={} ({} iterations), salt={}",
                kdf_count,
                1u64 << kdf_count,
                hex::encode(&salt)
            );

            return Ok(Rar5EncryptionParams {
                salt,
                check_value,
                kdf_count,
            });
        }

        // ── File header (type 2): scan extra area for encryption records ──
        if header_type == HEADER_TYPE_FILE && extra_size > 0 {
            // Extra area is at the END of the header (header_size includes it).
            // extra_start = header_data_end - extra_size
            if extra_size > header_size {
                // Malformed: extra_size exceeds header_size
                pos = header_data_end + data_size;
                continue;
            }
            let extra_start = header_data_end - extra_size;
            let extra_end = header_data_end; // extra_start + extra_size
            if extra_end > data_len {
                // Skip malformed header
                pos = header_data_end + data_size;
                continue;
            }

            let mut ex = extra_start;
            while ex + 2 <= extra_end {
                let record_size = match read_vint(data, &mut ex) {
                    Ok(s) => s as usize,
                    Err(_) => break,
                };
                if record_size == 0 || ex >= extra_end {
                    break;
                }
                // Record type
                let record_type = match read_vint(data, &mut ex) {
                    Ok(t) => t,
                    Err(_) => break,
                };

                if record_type == EXTRA_TYPE_ENCRYPTION {
                    // File encryption record
                    let _enc_version = match read_vint(data, &mut ex) {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    let enc_flags = match read_vint(data, &mut ex) {
                        Ok(f) => f,
                        Err(_) => break,
                    };
                    if ex >= extra_end {
                        break;
                    }
                    let kdf_count = data[ex];
                    ex += 1;
                    if ex + 16 > extra_end {
                        break;
                    }
                    let salt = data[ex..ex + 16].to_vec();
                    ex += 16;
                    // Skip IV (16 bytes) — we don't need it for password verification
                    if ex + 16 > extra_end {
                        break;
                    }
                    ex += 16;
                    let check_value = if enc_flags & 0x0001 != 0 {
                        if ex + 12 > extra_end {
                            break;
                        }
                        data[ex..ex + 12].to_vec()
                    } else {
                        return Err(FormatError::ParseError(
                            "file encryption record missing check value".into(),
                        ));
                    };

                    tracing::info!(
                        "RAR5 文件加密记录: kdf_count={} ({} iterations), salt={}",
                        kdf_count,
                        1u64 << kdf_count,
                        hex::encode(&salt)
                    );

                    return Ok(Rar5EncryptionParams {
                        salt,
                        check_value,
                        kdf_count,
                    });
                }

                // Skip to next record: advance past record data
                ex += record_size;
            }
        }

        // Advance to next header: data area is AFTER header_data_end
        pos = header_data_end + data_size;
    }

    Err(FormatError::ParseError(
        "no encryption header or file encryption record found in RAR5 archive".into(),
    ))
}

// ── Password verification core ─────────────────────────────────

/// Compute the pwcheck value from the derived v2 key material.
/// v2 = PBKDF2-HMAC-SHA256(password, salt, count + 32) → 32 bytes
fn compute_pwcheck(v2: &[u8; 32]) -> [u8; 8] {
    let mut pw = [0u8; 8];
    for i in 0..32 {
        pw[i % 8] ^= v2[i];
    }
    pw
}

/// Verify password against stored check value using two-step validation.
///
/// Step 1: pwcheck == check_value[0..8]
/// Step 2: SHA256(pwcheck)[0..4] == check_value[8..12]
fn verify_check_value(pwcheck: &[u8; 8], check_value: &[u8]) -> bool {
    if check_value.len() < 12 {
        return false;
    }

    // Step 1: direct comparison
    if pwcheck[..] != check_value[0..8] {
        return false;
    }

    // Step 2: SHA-256 hash check
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(pwcheck);
    hash[0..4] == check_value[8..12]
}

// ── ArchiveCracker impl ────────────────────────────────────────

impl ArchiveCracker for Rar5Cracker {
    fn format_name(&self) -> &'static str {
        "RAR5"
    }

    fn parse_crypto_params(&self, path: &Path) -> Result<CryptoParams, FormatError> {
        let data = fs::read(path).map_err(FormatError::Io)?;
        let file_size = data.len();
        tracing::info!(
            "RAR5 文件已加载: {} bytes ({:.1} KB)",
            file_size,
            file_size as f64 / 1024.0
        );

        let enc = find_encryption_params(&data)?;
        let iterations = if enc.kdf_count == 0 {
            // According to RAR5 spec, KDF count is the binary logarithm.
            // kdf_count = 0 → 1 iteration is not realistic for PBKDF2.
            // Default to a minimum of 2^15 = 32768 in practice.
            // The actual value is 1 << kdf_count, so for kdf_count = 0:
            1u32
        } else {
            1u32 << enc.kdf_count
        };

        tracing::info!(
            "RAR5 加密参数: kdf_count={} base_iterations={} check_value_size={}",
            enc.kdf_count,
            iterations,
            enc.check_value.len()
        );

        Ok(CryptoParams {
            salt: enc.salt,
            iv: vec![], // Not needed for password verification in RAR5
            verification_block: enc.check_value, // stores the 12-byte check value
            expected_check: vec![],
            iterations,
            kdf: KdfType::Pbkdf2HmacSha256,
        })
    }

    fn try_password(&self, params: &CryptoParams, password: &[u8]) -> bool {
        // RAR5 uses count + 32 additional PBKDF2 rounds for the check value
        let count = params.iterations;
        let total_rounds = count.saturating_add(32);

        // Derive v2 = PBKDF2-HMAC-SHA256(password, salt, count + 32)
        let mut v2 = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password, &params.salt, total_rounds, &mut v2);

        let pwcheck = compute_pwcheck(&v2);
        verify_check_value(&pwcheck, &params.verification_block)
    }

    fn extract(
        &self,
        path: &Path,
        password: &str,
        output_dir: &Path,
    ) -> Result<(), FormatError> {
        tracing::info!(
            "解压 RAR5: {} -> {}",
            path.display(),
            output_dir.display()
        );

        std::fs::create_dir_all(output_dir).map_err(FormatError::Io)?;

        // Try 7z.exe first (7-Zip supports RAR5 extraction)
        let result = std::process::Command::new("7z.exe")
            .args([
                "x",
                &path.to_string_lossy(),
                &format!("-p{}", password),
                &format!("-o{}", output_dir.display()),
                "-y", // yes to all prompts
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();

        match result {
            Ok(status) if status.success() => {
                tracing::info!("RAR5 解压成功 (via 7z.exe)");
            }
            Ok(status) => {
                return Err(FormatError::Other(format!(
                    "7z.exe 解压失败 (exit code: {}). 请手动解压，密码: {}",
                    status.code().unwrap_or(-1),
                    password
                )));
            }
            Err(_) => {
                // 7z.exe not available — try "7z" without extension
                #[cfg(windows)]
                let sevenz = "7z.exe";
                #[cfg(not(windows))]
                let sevenz = "7z";

                let result2 = std::process::Command::new(sevenz)
                    .args([
                        "x",
                        &path.to_string_lossy(),
                        &format!("-p{}", password),
                        &format!("-o{}", output_dir.display()),
                        "-y",
                    ])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();

                match result2 {
                    Ok(status) if status.success() => {
                        tracing::info!("RAR5 解压成功 (via 7z)");
                    }
                    _ => {
                        // List extracted files if any were already created
                        if let Ok(entries) = std::fs::read_dir(output_dir) {
                            let count = entries.flatten().count();
                            if count > 0 {
                                return Ok(());
                            }
                        }
                        return Err(FormatError::Other(format!(
                            "RAR5 解压需要 7-Zip (7z.exe)。请手动解压，密码: {}",
                            password
                        )));
                    }
                }
            }
        }

        // Log extracted files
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
    use sha2::{Digest, Sha256};

    // ── Vint encoding tests ──

    #[test]
    fn test_read_vint_1byte() {
        let data = [0x42u8]; // 0x42 < 0x80 → 1 byte, value = 66
        let mut pos = 0;
        let val = read_vint(&data, &mut pos).unwrap();
        assert_eq!(val, 66);
        assert_eq!(pos, 1);
    }

    #[test]
    fn test_read_vint_2byte() {
        // 0x81 0x00 → first byte has MSB set, second doesn't
        // value = (0x81 & 0x7F) | (0x00 & 0x7F) << 7 = 0x01
        let data = [0x81u8, 0x00];
        let mut pos = 0;
        let val = read_vint(&data, &mut pos).unwrap();
        assert_eq!(val, 1);
        assert_eq!(pos, 2);
    }

    #[test]
    fn test_read_vint_3byte() {
        // 0x80 0x80 0x01
        // byte0: 0x80 & 0x7F = 0, shift=0, continue
        // byte1: 0x80 & 0x7F = 0, shift=7, continue
        // byte2: 0x01 & 0x7F = 1, shift=14
        // value = 0 | 0 | (1 << 14) = 16384
        let data = [0x80u8, 0x80, 0x01];
        let mut pos = 0;
        let val = read_vint(&data, &mut pos).unwrap();
        assert_eq!(val, 16384);
        assert_eq!(pos, 3);
    }

    // ── pwcheck computation test ──

    #[test]
    fn test_compute_pwcheck_known() {
        // All zeros → pwcheck should be all zeros
        let v2 = [0u8; 32];
        let pw = compute_pwcheck(&v2);
        assert_eq!(pw, [0u8; 8]);

        // All 0xFF → pwcheck should be all 0xFF (32 = 4 complete cycles of 8)
        let v2 = [0xFFu8; 32];
        let pw = compute_pwcheck(&v2);
        assert_eq!(pw, [0u8; 8]); // 0xFF ^ 0xFF ^ 0xFF ^ 0xFF = 0

        // Sequential values 0..31
        let mut v2 = [0u8; 32];
        for i in 0..32 {
            v2[i] = i as u8;
        }
        let pw = compute_pwcheck(&v2);
        // pos 0: 0 ^ 8 ^ 16 ^ 24 = 0 ^ 8 ^ 16 ^ 24 = 0 (0x00 ^ 0x08 ^ 0x10 ^ 0x18)
        // Let me compute: 0x00 ^ 0x08 = 0x08; 0x08 ^ 0x10 = 0x18; 0x18 ^ 0x18 = 0x00
        assert_eq!(pw[0], 0x00);
        // pos 1: 1 ^ 9 ^ 17 ^ 25 = 0x01 ^ 0x09 ^ 0x11 ^ 0x19
        // 0x01 ^ 0x09 = 0x08; 0x08 ^ 0x11 = 0x19; 0x19 ^ 0x19 = 0x00
        assert_eq!(pw[1], 0x00);
    }

    // ── verify_check_value tests ──

    #[test]
    fn test_verify_check_value_match() {
        let pwcheck = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
        // Compute SHA256(pwcheck) and take first 4 bytes
        let hash = Sha256::digest(pwcheck);
        let mut check_value = Vec::with_capacity(12);
        check_value.extend_from_slice(&pwcheck);
        check_value.extend_from_slice(&hash[0..4]);
        assert!(verify_check_value(&pwcheck, &check_value));
    }

    #[test]
    fn test_verify_check_value_wrong_pwcheck() {
        let pwcheck = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
        let wrong_pwcheck = [0x00; 8];
        let hash = Sha256::digest(pwcheck);
        let mut check_value = Vec::with_capacity(12);
        check_value.extend_from_slice(&pwcheck);
        check_value.extend_from_slice(&hash[0..4]);
        assert!(!verify_check_value(&wrong_pwcheck, &check_value));
    }

    #[test]
    fn test_verify_check_value_wrong_hash() {
        let pwcheck = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
        let mut check_value = Vec::with_capacity(12);
        check_value.extend_from_slice(&pwcheck);
        check_value.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // wrong hash
        assert!(!verify_check_value(&pwcheck, &check_value));
    }

    #[test]
    fn test_verify_check_value_short() {
        let pwcheck = [0u8; 8];
        // check_value too short (< 12 bytes)
        assert!(!verify_check_value(&pwcheck, &[0u8; 8]));
    }

    // ── try_password smoke test with known PBKDF2 output ──

    #[test]
    fn test_try_password_smoke() {
        // Test with known small values — we verify that the function
        // runs without panicking and returns false for wrong password.
        let params = CryptoParams {
            salt: b"0123456789abcdef".to_vec(), // 16 bytes
            iv: vec![],
            verification_block: vec![0u8; 12], // all zero check value
            expected_check: vec![],
            iterations: 1, // kdf_count = 0 → 1 base iteration
            kdf: KdfType::Pbkdf2HmacSha256,
        };
        let cracker = Rar5Cracker;

        // With all-zero check value, no real password would match
        // (unless by astronomical collision). This should return false.
        let result = cracker.try_password(&params, b"test");
        assert!(!result, "random password should not match all-zero check value");
    }

    // ── End-to-end PBKDF2 + check value self-test ──

    #[test]
    fn test_try_password_self_consistent() {
        // Derive check value ourselves using known password/salt,
        // then verify it passes.
        let password = b"zipperPassword@123456";
        let salt = b"0123456789abcdef"; // 16 bytes
        let kdf_count: u8 = 15; // 2^15 = 32768
        let base_count = 1u32 << kdf_count;

        // Derive v2 (simulating RAR5 encryption)
        let mut v2 = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, base_count + 32, &mut v2);
        let pwcheck = compute_pwcheck(&v2);

        // Build the check_value (12 bytes) as RAR5 would store it
        let hash = Sha256::digest(pwcheck);
        let mut check_value = Vec::with_capacity(12);
        check_value.extend_from_slice(&pwcheck);
        check_value.extend_from_slice(&hash[0..4]);

        // Now create CryptoParams and test
        let params = CryptoParams {
            salt: salt.to_vec(),
            iv: vec![],
            verification_block: check_value,
            expected_check: vec![],
            iterations: base_count,
            kdf: KdfType::Pbkdf2HmacSha256,
        };

        let cracker = Rar5Cracker;

        // Correct password should verify
        assert!(
            cracker.try_password(&params, password),
            "correct password should pass self-consistent check"
        );

        // Wrong password should fail
        assert!(
            !cracker.try_password(&params, b"wrongpassword"),
            "wrong password should fail"
        );
    }

    // ── vint header parsing smoke test ──

    #[test]
    fn test_parse_rar5_signature() {
        // Test that the signature check works
        let mut data = vec![0u8; 8];
        data[..8].copy_from_slice(RAR5_SIGNATURE);
        // Append a minimal valid header that fails later (not encryption header)
        // CRC32 + small header with type 5 (end of archive)
        let crc: u32 = 0xDEADBEEF;
        data.extend_from_slice(&crc.to_le_bytes());
        // header_size = 3 (type + flags, both 1 byte vints)
        data.push(0x03);
        // type = 5 (end of archive), 1-byte vint
        data.push(0x05);
        // flags = 0 (no extra, no data), 1-byte vint
        data.push(0x00);

        // Should return ParseError (no encryption header found)
        let result = find_encryption_params(&data);
        assert!(result.is_err());
        let err = result.unwrap_err();
        match err {
            FormatError::ParseError(ref msg) => {
                assert!(msg.contains("no encryption header"));
            }
            _ => panic!("expected ParseError, got {:?}", err),
        }
    }

    #[test]
    fn test_parse_empty_file() {
        let result = find_encryption_params(&[]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_wrong_signature() {
        let data = b"PK\x03\x04\x00\x00\x00\x00somezipdata";
        let result = find_encryption_params(data);
        assert!(matches!(result, Err(FormatError::UnsupportedFormat)));
    }
}
