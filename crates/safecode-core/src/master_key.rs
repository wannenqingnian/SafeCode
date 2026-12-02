use crate::crypto;
use zeroize::Zeroizing;

pub const MIN_MEMORY_KIB: u32 = 19_456;
pub const MIN_ITERATIONS: u32 = 2;
pub const MIN_SALT_BYTES: usize = 16;
pub const SECRET_KEY_BYTES: usize = 16;
pub const MASTER_MATERIAL_BYTES: usize = 64;

const SK_INFO: &[u8] = b"safecode-v2-sk";
const MASTER_INFO: &[u8] = b"safecode-v2-master";
const AUTH_INFO: &[u8] = b"safecode-v2-auth";
const MEK_INFO: &[u8] = b"safecode-v2-mek";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MasterKeyError {
    InvalidInput,
    WeakKdfParameters,
    DerivationFailed,
}

/// Derives the authentication key followed by the master-encryption key.
///
/// The optional 128-bit Secret Key is stretched with the account ID and XORed
/// with Argon2id output before the master key is separated into its two uses.
pub fn derive_master_key(
    password: &[u8],
    salt: &[u8],
    secret_key: Option<&[u8]>,
    account_id: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    enforce_minimum: bool,
) -> Result<[u8; MASTER_MATERIAL_BYTES], MasterKeyError> {
    if memory_kib > 256 * 1024
        || !(1..=10).contains(&iterations)
        || !(1..=8).contains(&parallelism)
        || memory_kib < 8 * parallelism
        || !(8..=64).contains(&salt.len())
        || secret_key.is_some_and(|key| key.len() != SECRET_KEY_BYTES)
    {
        return Err(MasterKeyError::InvalidInput);
    }
    if enforce_minimum
        && (memory_kib < MIN_MEMORY_KIB
            || iterations < MIN_ITERATIONS
            || salt.len() < MIN_SALT_BYTES)
    {
        return Err(MasterKeyError::WeakKdfParameters);
    }

    let mut password_key = Zeroizing::new([0u8; 32]);
    crypto::argon2id_into(
        password,
        salt,
        memory_kib,
        iterations,
        parallelism,
        password_key.as_mut(),
    )
    .map_err(|_| MasterKeyError::DerivationFailed)?;

    let mut stretched_secret = Zeroizing::new([0u8; 32]);
    if let Some(secret_key) = secret_key {
        *stretched_secret = crypto::hkdf_sha256(secret_key, account_id, SK_INFO);
    }
    for (left, right) in password_key.iter_mut().zip(stretched_secret.iter()) {
        *left ^= right;
    }
    let master_key = Zeroizing::new(crypto::hkdf_sha256(
        password_key.as_slice(),
        &[],
        MASTER_INFO,
    ));
    let auth_key = crypto::hkdf_sha256(master_key.as_slice(), &[], AUTH_INFO);
    let master_encryption_key = crypto::hkdf_sha256(master_key.as_slice(), &[], MEK_INFO);

    let mut output = [0u8; MASTER_MATERIAL_BYTES];
    output[..32].copy_from_slice(&auth_key);
    output[32..].copy_from_slice(&master_encryption_key);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_stable_distinct_keys_and_rejects_unsafe_parameters() {
        let salt = [7u8; 32];
        let first = derive_master_key(
            b"synthetic master password",
            &salt,
            None,
            b"",
            1024,
            1,
            1,
            false,
        )
        .unwrap();
        let second = derive_master_key(
            b"synthetic master password",
            &salt,
            None,
            b"",
            1024,
            1,
            1,
            false,
        )
        .unwrap();
        assert_eq!(first, second);
        assert_ne!(&first[..32], &first[32..]);

        let secret = [9u8; SECRET_KEY_BYTES];
        let with_secret = derive_master_key(
            b"synthetic master password",
            &salt,
            Some(&secret),
            b"account-id",
            1024,
            1,
            1,
            false,
        )
        .unwrap();
        assert_ne!(first, with_secret);

        assert_eq!(
            derive_master_key(b"password", &salt, Some(&[1; 15]), b"", 1024, 1, 1, false,),
            Err(MasterKeyError::InvalidInput)
        );
        assert_eq!(
            derive_master_key(b"password", &salt, None, b"", 1024, 1, 1, true,),
            Err(MasterKeyError::WeakKdfParameters)
        );
    }
}
