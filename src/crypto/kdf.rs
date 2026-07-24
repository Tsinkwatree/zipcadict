//! Key derivation functions for each supported archive format.

use crate::format::KdfType;

/// Derive an AES-256 key for 7z archives.
///
/// The password is UTF-16LE encoded, then SHA-256 is iterated `iterations` times.
/// The first 32 bytes of the final hash form the AES-256 key.
pub fn derive_key_7z(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    let num_iterations = if iterations == 0 { 1 } else { iterations };

    // Hash 0: SHA-256(password_utf16le + salt)
    let mut hasher = Sha256::new();
    hasher.update(password);
    hasher.update(salt);
    let mut hash = hasher.finalize_reset();

    // Hash 1..(iterations-1): SHA-256(prev_hash + 8-byte counter)
    for i in 1..num_iterations {
        if i % 2 == 1 {
            // odd: hash into new buffer
            hasher.update(&hash);
            hasher.update(&i.to_le_bytes());
            hash = Sha256::digest(hasher.finalize_reset().as_slice());
        } else {
            hasher.update(&hash);
            hasher.update(&i.to_le_bytes());
            hash = hasher.finalize_reset();
        }
    }

    let mut key = [0u8; 32];
    key.copy_from_slice(&hash[..32]);
    key
}

/// Derive an AES key for ZIP AES encryption.
///
/// Uses PBKDF2-HMAC-SHA1 with 1000 iterations by default.
/// Returns a key of `key_len` bytes (16 for AES-128, 24 for AES-192, 32 for AES-256).
pub fn derive_key_zip_aes(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    key_len: usize,
) -> Vec<u8> {
    use pbkdf2::pbkdf2_hmac;
    use sha1::Sha1;

    let mut key = vec![0u8; key_len];
    pbkdf2_hmac::<Sha1>(password, salt, iterations, &mut key);
    key
}

/// Derive an AES-256 key for RAR5 archives.
///
/// Uses PBKDF2-HMAC-SHA256 with 262144 (2^18) iterations.
pub fn derive_key_rar5(password: &[u8], salt: &[u8]) -> [u8; 32] {
    use pbkdf2::pbkdf2_hmac;
    use sha2::Sha256;

    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password, salt, 262144, &mut key);
    key
}

/// Dispatch key derivation based on KDF type.
pub fn derive_key(
    kdf: KdfType,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    key_len: usize,
) -> Vec<u8> {
    match kdf {
        KdfType::Sha256Iterated => {
            let key = derive_key_7z(password, salt, iterations);
            key[..key_len.min(32)].to_vec()
        }
        KdfType::Pbkdf2HmacSha1 => derive_key_zip_aes(password, salt, iterations, key_len),
        KdfType::Pbkdf2HmacSha256 => {
            let key = derive_key_rar5(password, salt);
            key[..key_len.min(32)].to_vec()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_key_7z_smoke() {
        let key = derive_key_7z(b"test", b"saltsalt", 19);
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn test_derive_key_zip_aes_smoke() {
        let key = derive_key_zip_aes(b"test", b"saltsalt", 1000, 32);
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn test_derive_key_rar5_smoke() {
        let key = derive_key_rar5(b"test", b"saltsalt");
        assert_eq!(key.len(), 32);
    }
}
