use safecode_core::{
    crypto, master_key, safeincloud, safeincloud_parser, security_audit, vault_snapshot,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

fn algorithm(id: u32) -> Result<crypto::AeadAlgorithm, JsError> {
    crypto::AeadAlgorithm::from_id(id).ok_or_else(|| JsError::new("unknown_algorithm"))
}

fn crypto_error(error: crypto::CryptoError) -> JsError {
    match error {
        crypto::CryptoError::InvalidInput => JsError::new("invalid_input"),
        crypto::CryptoError::AuthenticationFailed => JsError::new("authentication_failed"),
    }
}

fn backup_error(error: safecode_core::encrypted_backup::BackupError) -> JsError {
    use safecode_core::encrypted_backup::BackupError;
    JsError::new(match error {
        BackupError::InvalidFormat => "invalid_backup_format",
        BackupError::WeakKdfParameters => "weak_kdf_parameters",
        BackupError::LimitExceeded => "backup_limit_exceeded",
        BackupError::AuthenticationFailed => "authentication_failed",
        BackupError::DerivationFailed => "derivation_failed",
        BackupError::RandomUnavailable => "random_unavailable",
    })
}

fn master_key_error(error: master_key::MasterKeyError) -> JsError {
    JsError::new(match error {
        master_key::MasterKeyError::InvalidInput => "invalid_parameters",
        master_key::MasterKeyError::WeakKdfParameters => "weak_kdf_parameters",
        master_key::MasterKeyError::DerivationFailed => "derivation_failed",
    })
}

/// Output is ciphertext followed by the 16-byte authentication tag.
/// Supply a fresh cryptographically random nonce for each encryption.
#[wasm_bindgen]
pub fn seal(
    id: u32,
    key: Vec<u8>,
    nonce: &[u8],
    aad: &[u8],
    data: Vec<u8>,
) -> Result<Vec<u8>, JsError> {
    let key = Zeroizing::new(key);
    let mut output = Zeroizing::new(data);
    let tag = crypto::seal(algorithm(id)?, &key, nonce, aad, &mut output).map_err(crypto_error)?;
    output.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *output))
}

#[wasm_bindgen]
pub fn open(
    id: u32,
    key: Vec<u8>,
    nonce: &[u8],
    aad: &[u8],
    combined: &[u8],
) -> Result<Vec<u8>, JsError> {
    let key = Zeroizing::new(key);
    let data_len = combined
        .len()
        .checked_sub(crypto::TAG_LEN)
        .ok_or_else(|| JsError::new("invalid_input"))?;
    let (data, tag) = combined.split_at(data_len);
    let mut output = Zeroizing::new(data.to_vec());
    crypto::open(algorithm(id)?, &key, nonce, aad, &mut output, tag).map_err(crypto_error)?;
    Ok(std::mem::take(&mut *output))
}

#[wasm_bindgen]
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8]) -> Vec<u8> {
    let key = Zeroizing::new(crypto::hkdf_sha256(ikm, salt, info));
    key.to_vec()
}

#[wasm_bindgen]
pub fn hmac_sha256(key: Vec<u8>, message: Vec<u8>) -> Vec<u8> {
    let key = Zeroizing::new(key);
    let message = Zeroizing::new(message);
    Zeroizing::new(crypto::hmac_sha256(&key, &message)).to_vec()
}

#[wasm_bindgen]
pub fn sign_es256(pkcs8: Vec<u8>, message: &[u8]) -> Result<Vec<u8>, JsError> {
    let pkcs8 = Zeroizing::new(pkcs8);
    safecode_core::passkey::sign_es256(&pkcs8, message).map_err(crypto_error)
}

#[wasm_bindgen]
pub fn create_webauthn_credential(request: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::passkey::create_webauthn_credential_json(request).map_err(|error| {
        JsError::new(match error {
            safecode_core::passkey::WebAuthnError::InvalidInput => "invalid_webauthn_input",
            safecode_core::passkey::WebAuthnError::Crypto => "webauthn_crypto_error",
            safecode_core::passkey::WebAuthnError::Serialization => "webauthn_serialization_error",
        })
    })
}

#[wasm_bindgen]
pub fn create_webauthn_assertion(request: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::passkey::create_webauthn_assertion_json(request).map_err(|error| match error {
        safecode_core::passkey::WebAuthnError::InvalidInput => {
            JsError::new("invalid_webauthn_input")
        }
        safecode_core::passkey::WebAuthnError::Crypto => JsError::new("webauthn_crypto_error"),
        safecode_core::passkey::WebAuthnError::Serialization => {
            JsError::new("webauthn_serialization_error")
        }
    })
}

#[wasm_bindgen]
pub fn sha256(data: &[u8]) -> Vec<u8> {
    crypto::sha256(data).to_vec()
}

#[wasm_bindgen]
pub fn sha1(data: &[u8]) -> Vec<u8> {
    crypto::sha1(data).to_vec()
}

/// Returns JSON metadata. Field byte ranges are offsets into the input.
#[wasm_bindgen]
pub fn parse_kdbx_header(data: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::kdbx_header::parse_json(data).map_err(|_| JsError::new("invalid_kdbx_header"))
}

/// Decodes a strictly terminated and authenticated KDBX 3.1 hashed block stream.
#[wasm_bindgen]
pub fn read_kdbx_hashed_blocks(data: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::kdbx_stream::read_hashed_blocks(data)
        .map_err(|error| JsError::new(&format!("{error:?}")))
}

/// Decodes a strictly terminated and authenticated KDBX 4.x HMAC block stream.
#[wasm_bindgen]
pub fn read_kdbx_hmac_blocks(data: &[u8], hmac_key_base: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::kdbx_stream::read_hmac_blocks(data, hmac_key_base)
        .map_err(|error| JsError::new(&format!("{error:?}")))
}

/// Decompresses a KDBX payload with a 64 MiB output limit.
#[wasm_bindgen]
pub fn decompress_kdbx(data: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::kdbx_stream::decompress_gzip(data)
        .map_err(|error| JsError::new(&format!("{error:?}")))
}

/// Returns inner-header field metadata and byte ranges. XML follows `xmlStart`.
#[wasm_bindgen]
pub fn parse_kdbx_inner_header(data: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::kdbx_stream::parse_inner_header_json(data)
        .map_err(|error| JsError::new(&format!("{error:?}")))
}

/// Returns normalized database, folder, entry and attachment JSON.
#[wasm_bindgen]
pub fn parse_kdbx_database(document: &[u8], params: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::kdbx_xml::parse_database_json(document, params)
        .map_err(|error| JsError::new(&format!("{error:?}")))
}

/// Imports and authenticates a complete KeePass 3.1 or 4.x database.
#[wasm_bindgen]
pub fn import_kdbx_database(
    file: &[u8],
    password: &[u8],
    key_file: &[u8],
) -> Result<Vec<u8>, JsError> {
    let mut credentials = Zeroizing::new(Vec::with_capacity(4 + password.len() + key_file.len()));
    credentials.extend_from_slice(&(password.len() as u32).to_le_bytes());
    credentials.extend_from_slice(password);
    credentials.extend_from_slice(key_file);
    safecode_core::kdbx_import::import_database(file, &credentials).map_err(|error| {
        JsError::new(match error {
            safecode_core::kdbx_import::ImportError::Invalid => "invalid_kdbx",
            safecode_core::kdbx_import::ImportError::Unsupported => "unsupported_kdbx",
            safecode_core::kdbx_import::ImportError::Authentication => "kdbx_authentication_failed",
            safecode_core::kdbx_import::ImportError::Integrity => "kdbx_integrity_failed",
            safecode_core::kdbx_import::ImportError::Limit => "kdbx_limit_exceeded",
        })
    })
}

/// Parses a 1Password `.1pux` archive with the same ZIP and size limits as the
/// native client. Returns normalized vault, item, field and attachment JSON.
#[wasm_bindgen]
pub fn parse_onepux_archive(data: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::onepux::parse_archive_json(data)
        .map_err(|error| JsError::new(&format!("{error:?}")))
}

/// Seals a UTF-8 snapshot into a `SAFECODE_BAK` version 3 envelope.
/// Pass an empty salt to use a fresh 32-byte random salt.
#[wasm_bindgen]
pub fn seal_encrypted_backup(
    snapshot: Vec<u8>,
    password: Vec<u8>,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt: &[u8],
    enforce_minimum: bool,
) -> Result<Vec<u8>, JsError> {
    let snapshot = Zeroizing::new(snapshot);
    let password = Zeroizing::new(password);
    let salt = if salt.is_empty() { None } else { Some(salt) };
    safecode_core::encrypted_backup::seal_manual(
        &snapshot,
        &password,
        safecode_core::encrypted_backup::KdfOptions {
            memory_kib,
            iterations,
            parallelism,
            salt,
            enforce_minimum,
        },
    )
    .map_err(backup_error)
}

/// Opens a `SAFECODE_BAK` version 3 envelope and returns its UTF-8 snapshot.
#[wasm_bindgen]
pub fn open_encrypted_backup(
    envelope: Vec<u8>,
    password: Vec<u8>,
    enforce_minimum: bool,
) -> Result<Vec<u8>, JsError> {
    let envelope = Zeroizing::new(envelope);
    let password = Zeroizing::new(password);
    safecode_core::encrypted_backup::open_manual(&envelope, &password, enforce_minimum)
        .map_err(backup_error)
}

/// Seals a v2 automatic backup with an already unwrapped 32-byte backup key.
/// `kdf` is the existing vault KDF metadata as JSON.
#[wasm_bindgen]
pub fn seal_auto_backup_v2(
    snapshot: Vec<u8>,
    backup_key: Vec<u8>,
    kdf: &[u8],
) -> Result<Vec<u8>, JsError> {
    let snapshot = Zeroizing::new(snapshot);
    let backup_key = Zeroizing::new(backup_key);
    safecode_core::encrypted_backup::seal_auto_v2(&snapshot, &backup_key, kdf).map_err(backup_error)
}

/// Opens a v2 automatic backup by deriving its key from the master password.
#[wasm_bindgen]
pub fn open_auto_backup_v2(
    envelope: Vec<u8>,
    password: Vec<u8>,
    enforce_minimum: bool,
) -> Result<Vec<u8>, JsError> {
    let envelope = Zeroizing::new(envelope);
    let password = Zeroizing::new(password);
    safecode_core::encrypted_backup::open_auto_v2(&envelope, &password, enforce_minimum)
        .map_err(backup_error)
}

#[wasm_bindgen]
pub fn generate_password(length: usize, alphabet: &str) -> Result<String, JsError> {
    safecode_core::password_generator::password(length, &[alphabet]).map_err(crypto_error)
}

#[wasm_bindgen]
pub struct PasswordStrength {
    pub score: u8,
    pub entropy_bits: f64,
    pub feedback: u8,
}

/// Accepts UTF-16 code units, including unpaired surrogates.
#[wasm_bindgen]
pub fn evaluate_password_strength(password: Vec<u16>) -> PasswordStrength {
    let password = Zeroizing::new(password);
    let value = safecode_core::password_generator::evaluate_strength(&password);
    PasswordStrength {
        score: value.score,
        entropy_bits: value.entropy_bits,
        feedback: value.feedback,
    }
}

/// Derives the AES key used by existing browser extension vaults.
#[wasm_bindgen]
pub fn derive_extension_key(password: Vec<u8>, salt: &[u8]) -> Vec<u8> {
    let password = Zeroizing::new(password);
    let key = Zeroizing::new(crypto::derive_extension_key(&password, salt));
    key.to_vec()
}

#[wasm_bindgen]
pub fn random_bytes(length: usize) -> Result<Vec<u8>, JsError> {
    let mut bytes = vec![0u8; length];
    crypto::random_bytes(&mut bytes).map_err(|_| JsError::new("random_unavailable"))?;
    Ok(bytes)
}

#[wasm_bindgen]
pub fn ed25519_public(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    crypto::ed25519_public(seed)
        .map(|value| value.to_vec())
        .map_err(crypto_error)
}

#[wasm_bindgen]
pub fn ed25519_sign(seed: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    crypto::ed25519_sign(seed, message)
        .map(|value| value.to_vec())
        .map_err(crypto_error)
}

#[wasm_bindgen]
pub fn ed25519_verify(key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, JsError> {
    crypto::ed25519_verify(key, message, signature).map_err(crypto_error)
}

#[wasm_bindgen]
pub fn x25519_public(seed: Vec<u8>) -> Result<Vec<u8>, JsError> {
    let seed = Zeroizing::new(seed);
    crypto::x25519_public(&seed)
        .map(|value| value.to_vec())
        .map_err(crypto_error)
}

#[wasm_bindgen]
pub fn derive_bridge_key(
    seed: Vec<u8>,
    peer: &[u8],
    pairing_code: Vec<u8>,
) -> Result<Vec<u8>, JsError> {
    let seed = Zeroizing::new(seed);
    let pairing_code = Zeroizing::new(pairing_code);
    let key = Zeroizing::new(
        crypto::derive_bridge_key(&seed, peer, &pairing_code).map_err(crypto_error)?,
    );
    Ok(key.to_vec())
}

/// Derives a 32-byte Argon2id v1.3 key within the native client's resource bounds.
#[wasm_bindgen]
pub fn argon2id(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Vec<u8>, JsError> {
    if !(8..=64).contains(&salt.len())
        || !(1..=10).contains(&iterations)
        || !(1..=8).contains(&parallelism)
        || !(8 * parallelism..=256 * 1024).contains(&memory_kib)
    {
        return Err(JsError::new("invalid_parameters"));
    }
    let mut key = Zeroizing::new(vec![0; 32]);
    crypto::argon2id_into(
        password,
        salt,
        memory_kib,
        iterations,
        parallelism,
        &mut key,
    )
    .map_err(|_| JsError::new("derivation_failed"))?;
    Ok(std::mem::take(&mut *key))
}

/// Returns authentication key followed by master-encryption key.
#[wasm_bindgen]
pub fn derive_master_key(
    password: Vec<u8>,
    salt: &[u8],
    secret_key: Vec<u8>,
    account_id: &str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    enforce_minimum: bool,
) -> Result<Vec<u8>, JsError> {
    let password = Zeroizing::new(password);
    let secret_key = Zeroizing::new(secret_key);
    let derived = Zeroizing::new(
        master_key::derive_master_key(
            &password,
            salt,
            (!secret_key.is_empty()).then_some(secret_key.as_slice()),
            account_id.as_bytes(),
            memory_kib,
            iterations,
            parallelism,
            enforce_minimum,
        )
        .map_err(master_key_error)?,
    );
    Ok(derived.to_vec())
}

#[wasm_bindgen]
pub fn decrypt_safeincloud_db(
    bytes: &[u8],
    password: &[u8],
    limit: usize,
) -> Result<Vec<u8>, JsError> {
    let mut xml = safeincloud::decrypt_db(bytes, password, limit)
        .map_err(|error| JsError::new(&format!("{error:?}")))?;
    Ok(std::mem::take(&mut *xml))
}

#[wasm_bindgen]
pub fn detect_safeincloud_export(bytes: &[u8], file_name: &str) -> Result<Vec<u8>, JsError> {
    safeincloud::detect_header_json(bytes, file_name)
        .map_err(|error| JsError::new(&format!("{error:?}")))
}

/// Returns a UTF-8 JSON document of an XML tree or CSV rows.
#[wasm_bindgen]
pub fn parse_safeincloud_export(bytes: &[u8], csv: bool) -> Result<Vec<u8>, JsError> {
    let parsed = if csv {
        safeincloud_parser::parse_csv(bytes)
    } else {
        safeincloud_parser::parse_xml(bytes)
    };
    parsed.map_err(|error| JsError::new(&format!("{error:?}")))
}

/// Returns UTF-8 JSON cards. Assign an ID and timestamp when importing each card.
#[wasm_bindgen]
pub fn map_safeincloud_csv(bytes: &[u8]) -> Result<Vec<u8>, JsError> {
    safeincloud_parser::map_csv(bytes).map_err(|error| JsError::new(&format!("{error:?}")))
}

/// Returns UTF-8 JSON cards, labels and warnings for a SafeInCloud XML export.
#[wasm_bindgen]
pub fn map_safeincloud_xml(bytes: &[u8]) -> Result<Vec<u8>, JsError> {
    safeincloud_parser::map_xml(bytes).map_err(|error| JsError::new(&format!("{error:?}")))
}

/// Maps incoming SafeInCloud match keys to existing indices.
#[wasm_bindgen]
pub fn match_safeincloud_cards(request: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::safeincloud_import::match_cards(request)
        .map_err(|_| JsError::new("invalid_input"))
}

/// Applies the SafeInCloud field merge policy to two JSON field sets.
#[wasm_bindgen]
pub fn merge_safeincloud_fields(request: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::safeincloud_import::merge_cards(request)
        .map_err(|_| JsError::new("invalid_input"))
}

/// Plans sync decisions from item revisions, timestamps and canonical content.
#[wasm_bindgen]
pub fn plan_cloud_sync_items(request: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::cloud_sync::plan_items(request)
        .map_err(|error| JsError::new(&format!("{error:?}")))
}

#[wasm_bindgen]
pub fn plan_cloud_sync_structure(request: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::cloud_sync::plan_structure(request)
        .map_err(|error| JsError::new(&format!("{error:?}")))
}

#[wasm_bindgen]
pub fn plan_cloud_sync_conflicts(request: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::cloud_sync::plan_conflicts(request)
        .map_err(|error| JsError::new(&format!("{error:?}")))
}

#[wasm_bindgen]
pub fn plan_cloud_sync_folder_order(request: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::cloud_sync::plan_folder_order(request)
        .map_err(|error| JsError::new(&format!("{error:?}")))
}

#[wasm_bindgen]
pub fn totp_code(
    algorithm: u32,
    secret: &[u8],
    counter: u64,
    digits: u32,
) -> Result<String, JsError> {
    safecode_core::totp::generate_code(algorithm as u8, secret, counter, digits as u8)
        .map_err(|error| JsError::new(&format!("{error:?}")))
}

#[wasm_bindgen]
pub fn totp_decode_base32(secret: &str) -> Result<Vec<u8>, JsError> {
    safecode_core::totp::decode_base32(secret).map_err(|error| JsError::new(&format!("{error:?}")))
}

#[wasm_bindgen]
pub fn totp_parse_uri(input: &str) -> Result<String, JsError> {
    safecode_core::totp::parse_uri_json(input).map_err(|error| JsError::new(&format!("{error:?}")))
}

#[wasm_bindgen]
pub fn parse_general_import(source: u32, input: &[u8]) -> Result<Vec<u8>, JsError> {
    safecode_core::general_import::parse_source(source as u8, input)
        .map_err(|error| JsError::new(&format!("{error:?}")))
}

#[wasm_bindgen]
pub fn export_general_import(source: u32, request_json: &[u8]) -> Result<String, JsError> {
    safecode_core::general_import::export_source(source as u8, request_json)
        .map_err(|error| JsError::new(&format!("{error:?}")))
        .and_then(|bytes| String::from_utf8(bytes).map_err(|_| JsError::new("invalid_utf8_output")))
}

#[wasm_bindgen]
pub fn build_backup_snapshot(request_json: &[u8]) -> Result<Vec<u8>, JsError> {
    vault_snapshot::build_snapshot(request_json).map_err(|error| {
        JsError::new(match error {
            vault_snapshot::SnapshotError::InvalidInput => "invalid_snapshot",
            vault_snapshot::SnapshotError::LimitExceeded => "snapshot_limit_exceeded",
        })
    })
}

#[wasm_bindgen]
pub fn analyze_security(request_json: &[u8]) -> Result<Vec<u8>, JsError> {
    security_audit::analyze(request_json).map_err(|error| {
        JsError::new(match error {
            security_audit::AuditError::InvalidInput => "invalid_security_input",
            security_audit::AuditError::LimitExceeded => "security_limit_exceeded",
        })
    })
}

#[wasm_bindgen]
pub fn format_recovery_key(raw: &[u8]) -> Result<String, JsError> {
    safecode_core::recovery_key::format(raw).map_err(|error| JsError::new(&format!("{error:?}")))
}

#[wasm_bindgen]
pub fn parse_recovery_key(formatted: &str) -> Result<Vec<u8>, JsError> {
    safecode_core::recovery_key::parse(formatted)
        .map(|raw| raw.to_vec())
        .map_err(|error| JsError::new(&format!("{error:?}")))
}
