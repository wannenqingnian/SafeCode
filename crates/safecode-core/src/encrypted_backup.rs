use crate::crypto::{self, AeadAlgorithm, CryptoError};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const MAX_BACKUP_BYTES: usize = 256 * 1024 * 1024;
pub const MIN_MEMORY_KIB: u32 = 19_456;
pub const MIN_ITERATIONS: u32 = 2;
pub const MIN_SALT_BYTES: usize = 16;

const BACKUP_MAGIC: &str = "SAFECODE_BAK";
const BACKUP_AAD: &[u8] = b"safecode:v2:encrypted_backup";
const AUTO_BACKUP_MAGIC: &str = "SAFECODE_AUTOBACKUP_V2";
const AUTO_BACKUP_AAD: &[u8] = b"safecode:v2:auto_backup:v2";
const AUTO_BACKUP_SALT: &[u8] = b"safecode:autobackup-salt:v1";
const AUTO_BACKUP_INFO: &[u8] = b"safecode:autobackup-key:v2";
const MASTER_INFO: &[u8] = b"safecode-v2-master";
const MEK_INFO: &[u8] = b"safecode-v2-mek";
const XCHACHA_NONCE_BYTES: usize = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfOptions<'a> {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: Option<&'a [u8]>,
    pub enforce_minimum: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupError {
    InvalidFormat,
    WeakKdfParameters,
    LimitExceeded,
    AuthenticationFailed,
    DerivationFailed,
    RandomUnavailable,
}

#[derive(Debug, Deserialize, Serialize)]
struct BackupEnvelope {
    magic: String,
    version: u32,
    kdf: BackupKdf,
    #[serde(rename = "box")]
    encrypted: BackupBox,
}

#[derive(Debug, Deserialize, Serialize)]
struct BackupKdf {
    algo: String,
    #[serde(rename = "memoryKiB")]
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct BackupBox {
    v: u32,
    alg: String,
    n: String,
    c: String,
    t: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct AutoBackupEnvelope {
    magic: String,
    kdf: BackupKdf,
    #[serde(rename = "box")]
    encrypted: BackupBox,
}

/// Encrypts a UTF-8 snapshot into the existing `SAFECODE_BAK` version 3
/// envelope. When `salt` is omitted, a fresh 32-byte salt is generated.
pub fn seal_manual(
    snapshot: &[u8],
    password: &[u8],
    options: KdfOptions<'_>,
) -> Result<Vec<u8>, BackupError> {
    if snapshot.len() > MAX_BACKUP_BYTES || password.is_empty() {
        return Err(BackupError::LimitExceeded);
    }
    validate_kdf(options)?;

    let mut generated_salt = Zeroizing::new(Vec::new());
    let salt = match options.salt {
        Some(value) => value,
        None => {
            generated_salt.resize(32, 0);
            crypto::random_bytes(&mut generated_salt)
                .map_err(|_| BackupError::RandomUnavailable)?;
            generated_salt.as_slice()
        }
    };
    let master_encryption_key = derive_mek(password, salt, options)?;
    let mut nonce = Zeroizing::new([0u8; XCHACHA_NONCE_BYTES]);
    crypto::random_bytes(nonce.as_mut()).map_err(|_| BackupError::RandomUnavailable)?;
    let mut ciphertext = Zeroizing::new(snapshot.to_vec());
    let tag = crypto::seal(
        AeadAlgorithm::XChaCha20Poly1305,
        master_encryption_key.as_slice(),
        nonce.as_ref(),
        BACKUP_AAD,
        &mut ciphertext,
    )
    .map_err(crypto_backup_error)?;

    let envelope = BackupEnvelope {
        magic: BACKUP_MAGIC.to_owned(),
        version: 3,
        kdf: BackupKdf {
            algo: "argon2id".to_owned(),
            memory_kib: options.memory_kib,
            iterations: options.iterations,
            parallelism: options.parallelism,
            salt: STANDARD.encode(salt),
        },
        encrypted: BackupBox {
            v: 1,
            alg: "xchacha20-poly1305".to_owned(),
            n: STANDARD.encode(nonce.as_ref()),
            c: STANDARD.encode(ciphertext.as_slice()),
            t: STANDARD.encode(tag),
        },
    };
    let encoded =
        Zeroizing::new(serde_json::to_vec(&envelope).map_err(|_| BackupError::InvalidFormat)?);
    if encoded.len() > MAX_BACKUP_BYTES {
        return Err(BackupError::LimitExceeded);
    }
    Ok(encoded.to_vec())
}

/// Authenticates and decrypts a `SAFECODE_BAK` version 3 envelope.
pub fn open_manual(
    envelope: &[u8],
    password: &[u8],
    enforce_minimum: bool,
) -> Result<Vec<u8>, BackupError> {
    if envelope.len() > MAX_BACKUP_BYTES || password.is_empty() {
        return Err(BackupError::InvalidFormat);
    }
    let parsed: BackupEnvelope =
        serde_json::from_slice(envelope).map_err(|_| BackupError::InvalidFormat)?;
    if parsed.magic != BACKUP_MAGIC
        || parsed.version != 3
        || parsed.kdf.algo != "argon2id"
        || parsed.encrypted.v != 1
        || parsed.encrypted.alg != "xchacha20-poly1305"
    {
        return Err(BackupError::InvalidFormat);
    }
    let salt = STANDARD
        .decode(parsed.kdf.salt.as_bytes())
        .map_err(|_| BackupError::InvalidFormat)?;
    let nonce = STANDARD
        .decode(parsed.encrypted.n.as_bytes())
        .map_err(|_| BackupError::InvalidFormat)?;
    let tag = STANDARD
        .decode(parsed.encrypted.t.as_bytes())
        .map_err(|_| BackupError::InvalidFormat)?;
    let ciphertext = STANDARD
        .decode(parsed.encrypted.c.as_bytes())
        .map_err(|_| BackupError::InvalidFormat)?;
    if nonce.len() != XCHACHA_NONCE_BYTES || tag.len() != crypto::TAG_LEN || salt.len() > 64 {
        return Err(BackupError::InvalidFormat);
    }
    let options = KdfOptions {
        memory_kib: parsed.kdf.memory_kib,
        iterations: parsed.kdf.iterations,
        parallelism: parsed.kdf.parallelism,
        salt: Some(&salt),
        enforce_minimum,
    };
    validate_kdf(options)?;
    let master_encryption_key = derive_mek(password, &salt, options)?;
    let mut plaintext = Zeroizing::new(ciphertext);
    crypto::open(
        AeadAlgorithm::XChaCha20Poly1305,
        master_encryption_key.as_slice(),
        &nonce,
        BACKUP_AAD,
        &mut plaintext,
        &tag,
    )
    .map_err(crypto_backup_error)?;
    Ok(std::mem::take(&mut *plaintext))
}

/// Encrypts an automatic-backup snapshot with an already unwrapped backup key.
/// `kdf_json` is the existing vault KDF metadata carried by the envelope.
pub fn seal_auto_v2(
    snapshot: &[u8],
    backup_key: &[u8],
    kdf_json: &[u8],
) -> Result<Vec<u8>, BackupError> {
    if snapshot.len() > MAX_BACKUP_BYTES || backup_key.len() != 32 {
        return Err(BackupError::LimitExceeded);
    }
    let kdf: BackupKdf =
        serde_json::from_slice(kdf_json).map_err(|_| BackupError::InvalidFormat)?;
    validate_serialized_kdf(&kdf, false)?;
    let encrypted = encrypt_snapshot(snapshot, backup_key, AUTO_BACKUP_AAD)?;
    let encoded = Zeroizing::new(
        serde_json::to_vec(&AutoBackupEnvelope {
            magic: AUTO_BACKUP_MAGIC.to_owned(),
            kdf,
            encrypted,
        })
        .map_err(|_| BackupError::InvalidFormat)?,
    );
    if encoded.len() > MAX_BACKUP_BYTES {
        return Err(BackupError::LimitExceeded);
    }
    Ok(encoded.to_vec())
}

/// Decrypts a v2 automatic backup by deriving its backup key from the master
/// password and the KDF metadata in the envelope.
pub fn open_auto_v2(
    envelope: &[u8],
    password: &[u8],
    enforce_minimum: bool,
) -> Result<Vec<u8>, BackupError> {
    if envelope.len() > MAX_BACKUP_BYTES || password.is_empty() {
        return Err(BackupError::InvalidFormat);
    }
    let parsed: AutoBackupEnvelope =
        serde_json::from_slice(envelope).map_err(|_| BackupError::InvalidFormat)?;
    if parsed.magic != AUTO_BACKUP_MAGIC {
        return Err(BackupError::InvalidFormat);
    }
    let salt = decode_kdf_salt(&parsed.kdf)?;
    let options = KdfOptions {
        memory_kib: parsed.kdf.memory_kib,
        iterations: parsed.kdf.iterations,
        parallelism: parsed.kdf.parallelism,
        salt: Some(&salt),
        enforce_minimum,
    };
    validate_kdf(options)?;
    let master_encryption_key = derive_mek(password, &salt, options)?;
    let auto_backup_key = Zeroizing::new(crypto::hkdf_sha256(
        master_encryption_key.as_slice(),
        AUTO_BACKUP_SALT,
        AUTO_BACKUP_INFO,
    ));
    decrypt_envelope(
        &parsed.encrypted,
        auto_backup_key.as_slice(),
        AUTO_BACKUP_AAD,
    )
}

fn encrypt_snapshot(snapshot: &[u8], key: &[u8], aad: &[u8]) -> Result<BackupBox, BackupError> {
    let mut nonce = Zeroizing::new([0u8; XCHACHA_NONCE_BYTES]);
    crypto::random_bytes(nonce.as_mut()).map_err(|_| BackupError::RandomUnavailable)?;
    let mut ciphertext = Zeroizing::new(snapshot.to_vec());
    let tag = crypto::seal(
        AeadAlgorithm::XChaCha20Poly1305,
        key,
        nonce.as_ref(),
        aad,
        &mut ciphertext,
    )
    .map_err(crypto_backup_error)?;
    Ok(BackupBox {
        v: 1,
        alg: "xchacha20-poly1305".to_owned(),
        n: STANDARD.encode(nonce.as_ref()),
        c: STANDARD.encode(ciphertext.as_slice()),
        t: STANDARD.encode(tag),
    })
}

fn decrypt_envelope(encrypted: &BackupBox, key: &[u8], aad: &[u8]) -> Result<Vec<u8>, BackupError> {
    if encrypted.v != 1 || encrypted.alg != "xchacha20-poly1305" {
        return Err(BackupError::InvalidFormat);
    }
    let nonce = STANDARD
        .decode(encrypted.n.as_bytes())
        .map_err(|_| BackupError::InvalidFormat)?;
    let tag = STANDARD
        .decode(encrypted.t.as_bytes())
        .map_err(|_| BackupError::InvalidFormat)?;
    let ciphertext = STANDARD
        .decode(encrypted.c.as_bytes())
        .map_err(|_| BackupError::InvalidFormat)?;
    if nonce.len() != XCHACHA_NONCE_BYTES || tag.len() != crypto::TAG_LEN {
        return Err(BackupError::InvalidFormat);
    }
    let mut plaintext = Zeroizing::new(ciphertext);
    crypto::open(
        AeadAlgorithm::XChaCha20Poly1305,
        key,
        &nonce,
        aad,
        &mut plaintext,
        &tag,
    )
    .map_err(crypto_backup_error)?;
    Ok(std::mem::take(&mut *plaintext))
}

fn decode_kdf_salt(kdf: &BackupKdf) -> Result<Zeroizing<Vec<u8>>, BackupError> {
    Ok(Zeroizing::new(
        STANDARD
            .decode(kdf.salt.as_bytes())
            .map_err(|_| BackupError::InvalidFormat)?,
    ))
}

fn validate_serialized_kdf(kdf: &BackupKdf, enforce_minimum: bool) -> Result<(), BackupError> {
    if kdf.algo != "argon2id" {
        return Err(BackupError::InvalidFormat);
    }
    let salt = decode_kdf_salt(kdf)?;
    validate_kdf(KdfOptions {
        memory_kib: kdf.memory_kib,
        iterations: kdf.iterations,
        parallelism: kdf.parallelism,
        salt: Some(&salt),
        enforce_minimum,
    })
}

fn validate_kdf(options: KdfOptions<'_>) -> Result<(), BackupError> {
    let salt_len = options.salt.map_or(0, <[u8]>::len);
    if options.memory_kib > 256 * 1024
        || !(1..=10).contains(&options.iterations)
        || !(1..=8).contains(&options.parallelism)
        || options.memory_kib < 8 * options.parallelism
        || (options.salt.is_some() && !(8..=64).contains(&salt_len))
    {
        return Err(BackupError::InvalidFormat);
    }
    if options.enforce_minimum
        && (options.memory_kib < MIN_MEMORY_KIB
            || options.iterations < MIN_ITERATIONS
            || options.salt.is_some_and(|salt| salt.len() < MIN_SALT_BYTES))
    {
        return Err(BackupError::WeakKdfParameters);
    }
    Ok(())
}

fn derive_mek(
    password: &[u8],
    salt: &[u8],
    options: KdfOptions<'_>,
) -> Result<Zeroizing<[u8; 32]>, BackupError> {
    let password = Zeroizing::new(password.to_vec());
    let mut argon_output = Zeroizing::new([0u8; 32]);
    crypto::argon2id_into(
        &password,
        salt,
        options.memory_kib,
        options.iterations,
        options.parallelism,
        argon_output.as_mut(),
    )
    .map_err(|_| BackupError::DerivationFailed)?;
    let master = Zeroizing::new(crypto::hkdf_sha256(
        argon_output.as_slice(),
        &[],
        MASTER_INFO,
    ));
    Ok(Zeroizing::new(crypto::hkdf_sha256(
        master.as_slice(),
        &[],
        MEK_INFO,
    )))
}

fn crypto_backup_error(error: CryptoError) -> BackupError {
    match error {
        CryptoError::InvalidInput => BackupError::InvalidFormat,
        CryptoError::AuthenticationFailed => BackupError::AuthenticationFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn weak_options() -> KdfOptions<'static> {
        KdfOptions {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
            salt: Some(b"0123456789abcdef"),
            enforce_minimum: false,
        }
    }

    #[test]
    fn manual_backup_round_trips_and_authentication_is_enforced() {
        let snapshot = br#"{"version":3,"vaults":[],"folders":[],"items":[]}"#;
        let envelope = seal_manual(snapshot, b"correct horse", weak_options()).unwrap();
        assert_eq!(
            open_manual(&envelope, b"correct horse", false).unwrap(),
            snapshot
        );
        assert_eq!(
            open_manual(&envelope, b"wrong horse", false),
            Err(BackupError::AuthenticationFailed)
        );

        let mut tampered: BackupEnvelope = serde_json::from_slice(&envelope).unwrap();
        tampered.encrypted.t = STANDARD.encode([0u8; crypto::TAG_LEN]);
        let tampered = serde_json::to_vec(&tampered).unwrap();
        assert_eq!(
            open_manual(&tampered, b"correct horse", false),
            Err(BackupError::AuthenticationFailed)
        );
    }

    #[test]
    fn manual_backup_rejects_weak_parameters_and_limits() {
        let snapshot = br#"{"version":3}"#;
        let weak = KdfOptions {
            enforce_minimum: true,
            ..weak_options()
        };
        assert_eq!(
            seal_manual(snapshot, b"password", weak),
            Err(BackupError::WeakKdfParameters)
        );
        assert_eq!(
            seal_manual(&vec![0; MAX_BACKUP_BYTES + 1], b"password", weak_options()),
            Err(BackupError::LimitExceeded)
        );
    }

    #[test]
    fn generated_salt_meets_the_snapshot_safety_minimum() {
        let options = KdfOptions {
            memory_kib: MIN_MEMORY_KIB,
            iterations: MIN_ITERATIONS,
            parallelism: 1,
            salt: None,
            enforce_minimum: true,
        };
        let envelope = seal_manual(br#"{"version":3}"#, b"password", options).unwrap();
        let parsed: BackupEnvelope = serde_json::from_slice(&envelope).unwrap();
        assert_eq!(STANDARD.decode(parsed.kdf.salt).unwrap().len(), 32);
    }

    #[test]
    fn automatic_backup_v2_round_trips_and_rejects_the_wrong_password() {
        let snapshot = br#"{"version":3,"vaults":[],"folders":[],"items":[]}"#;
        let kdf = serde_json::to_vec(&BackupKdf {
            algo: "argon2id".to_owned(),
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
            salt: STANDARD.encode(b"0123456789abcdef"),
        })
        .unwrap();
        let password = b"correct automatic password";
        let master = derive_mek(
            password,
            b"0123456789abcdef",
            KdfOptions {
                memory_kib: 1024,
                iterations: 1,
                parallelism: 1,
                salt: Some(b"0123456789abcdef"),
                enforce_minimum: false,
            },
        )
        .unwrap();
        let backup_key = Zeroizing::new(crypto::hkdf_sha256(
            master.as_slice(),
            AUTO_BACKUP_SALT,
            AUTO_BACKUP_INFO,
        ));
        let envelope = seal_auto_v2(snapshot, backup_key.as_slice(), &kdf).unwrap();
        assert_eq!(open_auto_v2(&envelope, password, false).unwrap(), snapshot);
        assert_eq!(
            open_auto_v2(&envelope, b"wrong automatic password", false),
            Err(BackupError::AuthenticationFailed)
        );
    }

    #[test]
    fn malformed_envelopes_are_rejected_without_panics() {
        for value in [
            b"".as_slice(),
            b"null".as_slice(),
            br#"{"magic":"SAFECODE_BAK","version":4}"#.as_slice(),
            br#"{"magic":"SAFECODE_BAK","version":3,"kdf":{},"box":{}}"#.as_slice(),
        ] {
            assert_eq!(
                open_manual(value, b"password", false),
                Err(BackupError::InvalidFormat)
            );
        }
    }
}
