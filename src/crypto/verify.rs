//! Password verification — AES-CBC decryption + integrity check.

use crate::format::{CryptoParams, FormatError};

/// Verify a password against extracted crypto parameters.
///
/// This is the hot-path function called for every password attempt.
/// It derives the key using the appropriate KDF, then decrypts the
/// verification block and checks against the expected plaintext.
pub fn verify_password(params: &CryptoParams, password: &[u8]) -> bool {
    use super::kdf::derive_key;
    use aes::cipher::{BlockDecryptMut, KeyIvInit};

    // 1. Derive the AES key
    let key = derive_key(params.kdf, password, &params.salt, params.iterations, 32);

    // 2. AES-256-CBC decrypt the verification block
    let key_arr = aes::cipher::generic_array::GenericArray::from_slice(&key);
    let iv_arr = aes::cipher::generic_array::GenericArray::from_slice(&params.iv);

    let mut block = [0u8; 16];
    let len = params.verification_block.len().min(16);
    block[..len].copy_from_slice(&params.verification_block[..len]);

    type Aes256Cbc = cbc::Decryptor<aes::Aes256>;
    let mut decryptor = Aes256Cbc::new(key_arr, iv_arr);
    decryptor.decrypt_block_mut((&mut block).into());

    // 3. Compare with expected check data
    let check_len = params.expected_check.len().min(len);
    block[..check_len] == params.expected_check[..check_len]
}

/// Perform the full extract after the password is confirmed.
/// Delegates to the format-specific cracker.
///
/// Note: this is a placeholder. In production, each format's
/// `extract()` method handles the actual decompression.
pub fn extract_archive(
    cracker: &dyn super::super::format::ArchiveCracker,
    path: &std::path::Path,
    password: &str,
    output_dir: &std::path::Path,
) -> Result<(), FormatError> {
    cracker.extract(path, password, output_dir)
}
