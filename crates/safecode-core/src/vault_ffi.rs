use crate::crypto::{self, AeadAlgorithm, CryptoError};
use crate::master_key;
use crate::security_audit;
use crate::vault_snapshot;
use std::slice;
use zeroize::Zeroize;

/// # Safety
/// All buffers must be valid for the specified lengths, including non-null
/// pointers for empty buffers. Writable buffers must not overlap any other input.
#[no_mangle]
pub unsafe extern "C" fn safecode_aead_v1(
    algorithm: u32,
    operation: u32,
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    data: *mut u8,
    data_len: usize,
    tag: *mut u8,
) -> i32 {
    let Some(algorithm) = AeadAlgorithm::from_id(algorithm) else {
        return -1;
    };
    if operation > 1
        || nonce_len != algorithm.nonce_len()
        || key.is_null()
        || nonce.is_null()
        || aad.is_null()
        || data.is_null()
        || tag.is_null()
        || aad_len > isize::MAX as usize
        || data_len > isize::MAX as usize
    {
        return -1;
    }
    let key = unsafe { slice::from_raw_parts(key, 32) };
    let nonce = unsafe { slice::from_raw_parts(nonce, nonce_len) };
    let aad = unsafe { slice::from_raw_parts(aad, aad_len) };
    let data = unsafe { slice::from_raw_parts_mut(data, data_len) };
    let tag = unsafe { slice::from_raw_parts_mut(tag, crypto::TAG_LEN) };
    let result = if operation == 0 {
        crypto::seal(algorithm, key, nonce, aad, data).map(|value| tag.copy_from_slice(&value))
    } else {
        crypto::open(algorithm, key, nonce, aad, data, tag)
    };
    match result {
        Ok(()) => 0,
        Err(CryptoError::InvalidInput) => -1,
        Err(CryptoError::AuthenticationFailed) => -2,
    }
}

/// # Safety
/// All buffers must be valid for the specified lengths, including non-null
/// pointers for empty buffers. The 32-byte output must not overlap the inputs.
#[no_mangle]
pub unsafe extern "C" fn safecode_hkdf_sha256_v1(
    ikm: *const u8,
    ikm_len: usize,
    salt: *const u8,
    salt_len: usize,
    info: *const u8,
    info_len: usize,
    out: *mut u8,
) -> i32 {
    if [ikm, salt, info, out.cast_const()]
        .iter()
        .any(|p| p.is_null())
        || [ikm_len, salt_len, info_len]
            .iter()
            .any(|len| *len > isize::MAX as usize)
    {
        return -1;
    }
    let mut key = crypto::hkdf_sha256(
        unsafe { slice::from_raw_parts(ikm, ikm_len) },
        unsafe { slice::from_raw_parts(salt, salt_len) },
        unsafe { slice::from_raw_parts(info, info_len) },
    );
    unsafe { slice::from_raw_parts_mut(out, 32) }.copy_from_slice(&key);
    key.zeroize();
    0
}

/// # Safety
/// Input pointers are valid and non-null for their specified lengths. Output
/// pointers point to distinct writable slots and do not alias any input.
#[no_mangle]
pub unsafe extern "C" fn safecode_decrypt_sic_v1(
    bytes: *const u8,
    len: usize,
    password: *const u8,
    password_len: usize,
    limit: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    use crate::safeincloud::{self, ImportError};
    if bytes.is_null()
        || password.is_null()
        || out.is_null()
        || out_len.is_null()
        || len > isize::MAX as usize
        || password_len > isize::MAX as usize
    {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    match safeincloud::decrypt_db(
        unsafe { slice::from_raw_parts(bytes, len) },
        unsafe { slice::from_raw_parts(password, password_len) },
        limit,
    ) {
        Ok(mut plaintext) => {
            unsafe { return_buffer(std::mem::take(&mut *plaintext), out, out_len) };
            0
        }
        Err(ImportError::InvalidFormat) => 1,
        Err(ImportError::UnsupportedVersion) => 2,
        Err(ImportError::Corrupt) => 3,
        Err(ImportError::InvalidPassword) => 4,
        Err(ImportError::OutputLimit) => 5,
    }
}

/// Detects a SafeInCloud native database, XML, CSV or unknown file.
///
/// # Safety
/// Buffer and output slots follow the same rules as safecode_decrypt_sic_v1.
/// Free returned bytes with safecode_release_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_detect_sic_v1(
    bytes: *const u8,
    len: usize,
    file_name: *const u8,
    file_name_len: usize,
    _operation: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    use crate::safeincloud::{self, ImportError};
    if bytes.is_null()
        || file_name.is_null()
        || out.is_null()
        || out_len.is_null()
        || len > isize::MAX as usize
        || file_name_len > isize::MAX as usize
    {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let file_name =
        match std::str::from_utf8(unsafe { slice::from_raw_parts(file_name, file_name_len) }) {
            Ok(value) => value,
            Err(_) => return -1,
        };
    match safeincloud::detect_header_json(unsafe { slice::from_raw_parts(bytes, len) }, file_name) {
        Ok(bytes) => {
            unsafe { return_buffer(bytes, out, out_len) };
            0
        }
        Err(ImportError::OutputLimit) => 1,
        _ => -1,
    }
}

unsafe fn return_buffer(bytes: Vec<u8>, out: *mut *mut u8, out_len: *mut usize) {
    let owned = bytes.into_boxed_slice();
    let len = owned.len();
    let ptr = Box::into_raw(owned).cast::<u8>();
    unsafe {
        out.write(ptr);
        out_len.write(len);
    }
}

/// # Safety
/// Input and output buffers follow the same rules as safecode_decrypt_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_generate_secret_v1(
    input: *const u8,
    input_len: usize,
    _reserved: *const u8,
    _reserved_len: usize,
    operation: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    use crate::password_generator;

    #[derive(serde::Deserialize)]
    struct Passphrase<'a> {
        count: usize,
        #[serde(borrow)]
        wordlist: Vec<&'a str>,
        separator: String,
        capitalize: bool,
        include_number: bool,
    }

    if input.is_null() || input_len > isize::MAX as usize || out.is_null() || out_len.is_null() {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let input = unsafe { slice::from_raw_parts(input, input_len) };
    if operation == 2 {
        if input.len() % 2 != 0 {
            return -1;
        }
        let units = zeroize::Zeroizing::new(
            input
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>(),
        );
        let Ok(encoded) = serde_json::to_vec(&password_generator::evaluate_strength(&units)) else {
            return -1;
        };
        unsafe { return_buffer(encoded, out, out_len) };
        return 0;
    }
    let secret = match operation {
        0 => {
            let Ok((length, pools)) = serde_json::from_slice::<(usize, Vec<&str>)>(input) else {
                return -1;
            };
            password_generator::password(length, &pools)
        }
        1 => {
            let Ok(options) = serde_json::from_slice::<Passphrase<'_>>(input) else {
                return -1;
            };
            password_generator::passphrase(
                options.count,
                &options.wordlist,
                &options.separator,
                options.capitalize,
                options.include_number,
            )
        }
        _ => return -1,
    };
    let Ok(secret) = secret else {
        return -1;
    };
    unsafe { return_buffer(secret.into_bytes(), out, out_len) };
    0
}

/// # Safety
/// Input and output buffers follow the same rules as safecode_decrypt_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_cloud_sync_plan_v1(
    input: *const u8,
    input_len: usize,
    _reserved: *const u8,
    _reserved_len: usize,
    operation: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if input.is_null() || input_len > isize::MAX as usize || out.is_null() || out_len.is_null() {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let input = unsafe { slice::from_raw_parts(input, input_len) };
    let result = match operation {
        0 => crate::cloud_sync::plan_items(input),
        1 => crate::cloud_sync::plan_structure(input),
        2 => crate::cloud_sync::plan_conflicts(input),
        3 => crate::cloud_sync::plan_folder_order(input),
        _ => return -1,
    };
    match result {
        Ok(bytes) => {
            unsafe { return_buffer(bytes, out, out_len) };
            0
        }
        Err(crate::cloud_sync::PlanError::InvalidInput) => -1,
        Err(crate::cloud_sync::PlanError::RevisionOverflow) => -2,
    }
}

/// # Safety
/// Input and output buffers follow the same rules as safecode_decrypt_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_seal_item_v1(
    vault_id: *const u8,
    vault_id_len: usize,
    item_id: *const u8,
    item_id_len: usize,
    vault_key: *const u8,
    payload: *const u8,
    payload_len: usize,
    algorithm: u32,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    use crate::item_seal::{self, SealError};
    let Some(algorithm) = AeadAlgorithm::from_id(algorithm) else {
        return -1;
    };
    if vault_id.is_null()
        || item_id.is_null()
        || vault_key.is_null()
        || payload.is_null()
        || out.is_null()
        || out_len.is_null()
        || vault_id_len > isize::MAX as usize
        || item_id_len > isize::MAX as usize
        || payload_len > isize::MAX as usize
    {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let vault_id =
        match std::str::from_utf8(unsafe { slice::from_raw_parts(vault_id, vault_id_len) }) {
            Ok(value) => value,
            Err(_) => return -1,
        };
    let item_id = match std::str::from_utf8(unsafe { slice::from_raw_parts(item_id, item_id_len) })
    {
        Ok(value) => value,
        Err(_) => return -1,
    };
    let vault_key: &[u8; 32] = unsafe { slice::from_raw_parts(vault_key, 32) }
        .try_into()
        .unwrap();
    let payload = unsafe { slice::from_raw_parts(payload, payload_len) };
    let sealed = match item_seal::seal_item(vault_id, item_id, vault_key, payload, algorithm) {
        Ok(value) => value,
        Err(SealError::InvalidInput) => return -1,
        Err(SealError::Crypto(_)) => return -2,
        Err(SealError::Serialization) => return -3,
    };
    let encoded = match serde_json::to_vec(&sealed) {
        Ok(value) => value,
        Err(_) => return -3,
    };
    unsafe { return_buffer(encoded, out, out_len) };
    0
}

/// # Safety
/// Input and output buffers follow the same rules as safecode_decrypt_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_totp_v1(
    operation: usize,
    algorithm: u32,
    secret: *const u8,
    secret_len: usize,
    counter: u64,
    digits: u32,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    use crate::totp::{self, TotpError};
    if secret.is_null() || out.is_null() || out_len.is_null() || secret_len > isize::MAX as usize {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let secret = unsafe { slice::from_raw_parts(secret, secret_len) };
    let result = match operation {
        0 => {
            let secret = match std::str::from_utf8(secret) {
                Ok(value) => value,
                Err(_) => return -1,
            };
            totp::decode_base32(secret).map(|bytes| bytes.to_vec())
        }
        1 => totp::generate_code(algorithm as u8, secret, counter, digits as u8)
            .map(|code| code.into_bytes()),
        2 => {
            let input = match std::str::from_utf8(secret) {
                Ok(value) => value,
                Err(_) => return -1,
            };
            totp::parse_uri_json(input).map(|json| json.into_bytes())
        }
        _ => return -1,
    };
    match result {
        Ok(bytes) => {
            unsafe { return_buffer(bytes, out, out_len) };
            0
        }
        Err(TotpError::InvalidBase32) => -1,
        Err(TotpError::InvalidConfig) => 1,
        Err(TotpError::InvalidParameters) => -2,
    }
}

/// Parses or exports a general password-manager interchange format.
///
/// `operation` values 0..=8 parse the corresponding source and 16..=24 export it.
/// The successful result is UTF-8 JSON.
///
/// # Safety
/// Input and output buffers follow the same rules as safecode_decrypt_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_general_import_v1(
    input: *const u8,
    input_len: usize,
    _unused: *const u8,
    _unused_len: usize,
    operation: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    use crate::general_import::{export_source, parse_source, GeneralImportError};
    if input.is_null() || out.is_null() || out_len.is_null() || input_len > isize::MAX as usize {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let input = unsafe { slice::from_raw_parts(input, input_len) };
    let result = if operation <= 8 {
        parse_source(operation as u8, input)
    } else if (16..=24).contains(&operation) {
        export_source((operation - 16) as u8, input)
    } else {
        return 1;
    };
    match result {
        Ok(bytes) => {
            unsafe { return_buffer(bytes, out, out_len) };
            0
        }
        Err(GeneralImportError::InvalidSource) => 1,
        Err(GeneralImportError::InvalidFormat) => 2,
        Err(GeneralImportError::XxeBlocked) => 3,
        Err(GeneralImportError::Limit) => 4,
    }
}

/// Validates and assembles a complete SafeCode v3 backup snapshot.
///
/// The unused options buffer and operation keep the native signature aligned
/// with the shared Dart buffer-operation bridge. `operation` must be zero.
///
/// # Safety
/// Buffer and output slots follow the same rules as safecode_decrypt_sic_v1.
/// Free returned bytes with safecode_release_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_build_backup_snapshot_v1(
    request: *const u8,
    request_len: usize,
    options: *const u8,
    options_len: usize,
    operation: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if request.is_null()
        || options.is_null()
        || out.is_null()
        || out_len.is_null()
        || request_len > isize::MAX as usize
        || options_len > isize::MAX as usize
        || operation != 0
    {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let request = unsafe { slice::from_raw_parts(request, request_len) };
    let result = vault_snapshot::build_snapshot(request);
    match result {
        Ok(bytes) => {
            unsafe { return_buffer(bytes, out, out_len) };
            0
        }
        Err(vault_snapshot::SnapshotError::InvalidInput) => 1,
        Err(vault_snapshot::SnapshotError::LimitExceeded) => 2,
    }
}

/// Computes the local weak/reused/stale password security report.
///
/// # Safety
/// Buffer and output slots follow the same rules as safecode_decrypt_sic_v1.
/// Free returned bytes with safecode_release_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_security_audit_v1(
    request: *const u8,
    request_len: usize,
    options: *const u8,
    options_len: usize,
    operation: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if request.is_null()
        || options.is_null()
        || out.is_null()
        || out_len.is_null()
        || request_len > isize::MAX as usize
        || options_len > isize::MAX as usize
        || operation != 0
    {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let request = unsafe { slice::from_raw_parts(request, request_len) };
    match security_audit::analyze(request) {
        Ok(bytes) => {
            unsafe { return_buffer(bytes, out, out_len) };
            0
        }
        Err(security_audit::AuditError::InvalidInput) => 1,
        Err(security_audit::AuditError::LimitExceeded) => 2,
    }
}

/// Formats (operation `0`) or parses (operation `1`) a 256-bit recovery key.
///
/// # Safety
/// Input and output buffers follow the same rules as safecode_decrypt_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_recovery_key_v1(
    input: *const u8,
    input_len: usize,
    _unused: *const u8,
    _unused_len: usize,
    operation: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    use crate::recovery_key::{format, parse, RecoveryKeyError};
    if input.is_null() || out.is_null() || out_len.is_null() || input_len > isize::MAX as usize {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let input = unsafe { slice::from_raw_parts(input, input_len) };
    let result = match operation {
        0 => format(input).map(String::into_bytes),
        1 => std::str::from_utf8(input)
            .map_err(|_| RecoveryKeyError::InvalidCharacter)
            .and_then(parse)
            .map(|raw| raw.to_vec()),
        _ => return -1,
    };
    match result {
        Ok(bytes) => {
            unsafe { return_buffer(bytes, out, out_len) };
            0
        }
        Err(RecoveryKeyError::InvalidCharacter) => 1,
        Err(RecoveryKeyError::InvalidLength) => 2,
    }
}

/// Computes a SHA-1 (algorithm `1`) or SHA-256 (algorithm `2`) digest.
///
/// # Safety
/// Input and output buffers follow the same rules as safecode_decrypt_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_hash_v1(
    algorithm: u32,
    data: *const u8,
    data_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if data.is_null() || out.is_null() || out_len.is_null() || data_len > isize::MAX as usize {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let data = unsafe { slice::from_raw_parts(data, data_len) };
    let digest = match algorithm {
        1 => crypto::sha1(data).to_vec(),
        2 => crypto::sha256(data).to_vec(),
        _ => return -2,
    };
    unsafe { return_buffer(digest, out, out_len) };
    0
}

/// Fills the output buffer with cryptographically secure random bytes.
///
/// # Safety
/// Input and output buffers follow the same rules as safecode_decrypt_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_random_v1(
    length: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() || length > isize::MAX as usize {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let mut bytes = vec![0u8; length];
    if crypto::random_bytes(&mut bytes).is_err() {
        return -2;
    }
    unsafe { return_buffer(bytes, out, out_len) };
    0
}

/// # Safety
/// Input and output buffers follow the same rules as safecode_decrypt_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_key_crypto_v1(
    first: *const u8,
    first_len: usize,
    second: *const u8,
    second_len: usize,
    operation: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if first.is_null()
        || second.is_null()
        || out.is_null()
        || out_len.is_null()
        || first_len > isize::MAX as usize
        || second_len > isize::MAX as usize
    {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let first = unsafe { slice::from_raw_parts(first, first_len) };
    let second = unsafe { slice::from_raw_parts(second, second_len) };
    let stream_result = match operation {
        16 if second.is_empty() => Some(crate::kdbx_stream::read_hashed_blocks(first)),
        17 if !second.is_empty() => Some(crate::kdbx_stream::read_hmac_blocks(first, second)),
        18 if second.is_empty() => Some(crate::kdbx_stream::parse_inner_header_json(first)),
        19 if second.is_empty() => Some(crate::kdbx_stream::decompress_gzip(first)),
        _ => None,
    };
    if let Some(result) = stream_result {
        return match result {
            Ok(bytes) => {
                unsafe { return_buffer(bytes, out, out_len) };
                0
            }
            Err(crate::kdbx_stream::StreamError::Invalid) => 1,
            Err(crate::kdbx_stream::StreamError::AuthenticationFailed) => 2,
            Err(crate::kdbx_stream::StreamError::Limit) => 3,
        };
    }
    let result = match operation {
        0 => Ok(crypto::sha256(first).to_vec()),
        1 => crypto::ed25519_public(first).map(|key| key.to_vec()),
        2 => crypto::ed25519_sign(first, second).map(|sig| sig.to_vec()),
        3 if first.len() == 96 => {
            let (key, signature) = first.split_at(32);
            crypto::ed25519_verify(key, second, signature).map(|valid| vec![u8::from(valid)])
        }
        4 => crypto::x25519_keypair(first).map(|(mut private, public)| {
            let mut pair = Vec::with_capacity(64);
            pair.extend_from_slice(&private);
            private.zeroize();
            pair.extend_from_slice(&public);
            pair
        }),
        5 if second.len() == 38 => {
            let (peer, code) = second.split_at(32);
            crypto::derive_bridge_key(first, peer, code).map(|key| key.to_vec())
        }
        6 => Ok(zeroize::Zeroizing::new(crypto::hmac_sha256(first, second)).to_vec()),
        7 => crate::passkey::sign_es256(first, second),
        8 if first.is_empty() && second.is_empty() => crate::passkey::generate_p256_keypair(),
        9 => Ok(zeroize::Zeroizing::new(crypto::sha512(first)).to_vec()),
        10 if second.len() == 40 => {
            let (seed, rounds) = second.split_at(32);
            let rounds = u64::from_le_bytes(rounds.try_into().unwrap());
            crate::kdbx_crypto::aes_kdf(first, seed, rounds)
                .map(|key| zeroize::Zeroizing::new(key).to_vec())
        }
        11 if second.len() == 48 => {
            let (key, iv) = second.split_at(32);
            crate::kdbx_crypto::decrypt_aes(first, key, iv)
        }
        12 if second.len() == 52 => {
            let (key, params) = second.split_at(32);
            let (nonce, offset) = params.split_at(12);
            let offset = u64::from_le_bytes(offset.try_into().unwrap());
            crate::kdbx_crypto::chacha_at(first, key, nonce, offset)
        }
        13 if second.len() == 48 => {
            let (key, params) = second.split_at(32);
            let (nonce, offset) = params.split_at(8);
            let offset = u64::from_le_bytes(offset.try_into().unwrap());
            crate::kdbx_crypto::salsa_at(first, key, nonce, offset)
        }
        14 if second.len() == 8 => {
            let Ok(path) = std::str::from_utf8(first) else {
                return -1;
            };
            let expected_len = u64::from_le_bytes(second.try_into().unwrap());
            crypto::sha256_file(std::path::Path::new(path), expected_len)
                .map(|hash| hash.to_vec())
                .map_err(|_| CryptoError::InvalidInput)
        }
        15 if second.is_empty() => {
            crate::kdbx_header::parse_json(first).map_err(|_| CryptoError::InvalidInput)
        }
        _ => return -1,
    };
    match result {
        Ok(bytes) => {
            unsafe { return_buffer(bytes, out, out_len) };
            0
        }
        Err(_) => -1,
    }
}

/// # Safety
/// Input and output buffers follow the same rules as safecode_decrypt_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_parse_sic_v1(
    input: *const u8,
    input_len: usize,
    _reserved: *const u8,
    _reserved_len: usize,
    format: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    use crate::safeincloud_parser::{self, ParseError};
    if input.is_null() || out.is_null() || out_len.is_null() || input_len > isize::MAX as usize {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let input = unsafe { slice::from_raw_parts(input, input_len) };
    let parsed = match format {
        0 => safeincloud_parser::parse_xml(input),
        1 => safeincloud_parser::parse_csv(input),
        2 => safeincloud_parser::map_csv(input),
        3 => safeincloud_parser::map_xml(input),
        4 => crate::safeincloud_import::match_cards(input).map_err(|_| ParseError::InvalidFormat),
        5 => crate::safeincloud_import::merge_cards(input).map_err(|_| ParseError::InvalidFormat),
        _ => return -1,
    };
    match parsed {
        Ok(bytes) => {
            unsafe { return_buffer(bytes, out, out_len) };
            0
        }
        Err(ParseError::InvalidFormat) => 1,
        Err(ParseError::XxeBlocked) => 2,
        Err(ParseError::Limit) => 3,
        Err(ParseError::AttachmentTooLarge) => 4,
    }
}

/// Parses a decrypted KDBX 3.1 XML payload or a complete KDBX 4.x inner
/// header plus XML payload. The second buffer is a UTF-8 JSON parameter object.
///
/// # Safety
/// Buffer and output slots follow the same rules as safecode_decrypt_sic_v1.
/// Free returned bytes with safecode_release_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_parse_kdbx_v1(
    document: *const u8,
    document_len: usize,
    params: *const u8,
    params_len: usize,
    _reserved: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    use crate::kdbx_xml::{self, KdbxXmlError};
    if document.is_null()
        || params.is_null()
        || out.is_null()
        || out_len.is_null()
        || document_len > isize::MAX as usize
        || params_len > isize::MAX as usize
    {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let parsed = kdbx_xml::parse_database_json(
        unsafe { slice::from_raw_parts(document, document_len) },
        unsafe { slice::from_raw_parts(params, params_len) },
    );
    match parsed {
        Ok(bytes) => {
            unsafe { return_buffer(bytes, out, out_len) };
            0
        }
        Err(KdbxXmlError::Invalid) => 1,
        Err(KdbxXmlError::XxeBlocked) => 2,
        Err(KdbxXmlError::Limit) => 3,
        Err(KdbxXmlError::AuthenticationFailed) => 4,
    }
}

/// Imports and authenticates a complete KeePass database.
///
/// The second buffer is `u32 little-endian password length || password bytes
/// || keyfile bytes`. Operation must be zero. The successful result is the
/// normalized UTF-8 JSON schema returned by `safecode_parse_kdbx_v1`.
///
/// # Safety
/// Buffer and output slots follow the same rules as safecode_decrypt_sic_v1.
/// Free returned bytes with safecode_release_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_import_kdbx_v1(
    file: *const u8,
    file_len: usize,
    credentials: *const u8,
    credentials_len: usize,
    operation: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    use crate::kdbx_import::{self, ImportError};
    if file.is_null()
        || credentials.is_null()
        || out.is_null()
        || out_len.is_null()
        || file_len > isize::MAX as usize
        || credentials_len > isize::MAX as usize
        || operation != 0
    {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let result =
        kdbx_import::import_database(unsafe { slice::from_raw_parts(file, file_len) }, unsafe {
            slice::from_raw_parts(credentials, credentials_len)
        });
    match result {
        Ok(bytes) => {
            unsafe { return_buffer(bytes, out, out_len) };
            0
        }
        Err(ImportError::Invalid) => 1,
        Err(ImportError::Unsupported) => 2,
        Err(ImportError::Authentication) => 3,
        Err(ImportError::Integrity) => 4,
        Err(ImportError::Limit) => 5,
    }
}

/// Creates (operation `0`) or signs (operation `1`) a WebAuthn credential.
/// The request and successful response are UTF-8 JSON documents.
///
/// # Safety
/// Buffer and output slots follow the same rules as safecode_decrypt_sic_v1.
/// Free returned bytes with safecode_release_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_webauthn_v1(
    request: *const u8,
    request_len: usize,
    _reserved: *const u8,
    _reserved_len: usize,
    operation: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    use crate::passkey::{self, WebAuthnError};
    if request.is_null() || out.is_null() || out_len.is_null() || request_len > isize::MAX as usize
    {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let request = unsafe { slice::from_raw_parts(request, request_len) };
    let result = match operation {
        0 => passkey::create_webauthn_credential_json(request),
        1 => passkey::create_webauthn_assertion_json(request),
        _ => return -1,
    };
    match result {
        Ok(bytes) => {
            unsafe { return_buffer(bytes, out, out_len) };
            0
        }
        Err(WebAuthnError::InvalidInput) => 1,
        Err(WebAuthnError::Crypto) => 2,
        Err(WebAuthnError::Serialization) => 3,
    }
}

/// Parses a 1Password `.1pux` archive into normalized vault, item, field and
/// attachment JSON. The archive is read in memory with strict ZIP and size
/// limits; no filesystem path from the archive is ever used.
///
/// # Safety
/// Buffer and output slots follow the same rules as safecode_decrypt_sic_v1.
/// Free returned bytes with safecode_release_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_parse_1pux_v1(
    archive: *const u8,
    archive_len: usize,
    _reserved: *const u8,
    _reserved_len: usize,
    _operation: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    use crate::onepux::{self, OnePuxError};
    if archive.is_null() || out.is_null() || out_len.is_null() || archive_len > isize::MAX as usize
    {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    match onepux::parse_archive_json(unsafe { slice::from_raw_parts(archive, archive_len) }) {
        Ok(bytes) => {
            unsafe { return_buffer(bytes, out, out_len) };
            0
        }
        Err(OnePuxError::Invalid) => 1,
        Err(OnePuxError::Limit) => 2,
        Err(OnePuxError::UnsafeArchive) => 3,
        Err(OnePuxError::MissingExport) => 4,
    }
}

/// Seals or opens manual encrypted backups and v2 automatic backups.
/// Operations: 0 seals `SAFECODE_BAK`, 1 opens it, 2 seals
/// `SAFECODE_AUTOBACKUP_V2` with a 32-byte backup key, and 3 opens the v2
/// automatic backup with the master password. Parameters are a UTF-8 JSON
/// object.
///
/// # Safety
/// Buffer and output slots follow the same rules as safecode_decrypt_sic_v1.
/// Free returned bytes with safecode_release_sic_v1.
#[no_mangle]
pub unsafe extern "C" fn safecode_encrypted_backup_v1(
    input: *const u8,
    input_len: usize,
    password: *const u8,
    password_len: usize,
    params: *const u8,
    params_len: usize,
    operation: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    use crate::encrypted_backup::{self, BackupError};

    #[derive(serde::Deserialize)]
    struct BackupParams {
        #[serde(rename = "memoryKiB")]
        memory_kib: Option<u32>,
        iterations: Option<u32>,
        parallelism: Option<u32>,
        salt: Option<String>,
        #[serde(rename = "enforceMinimum")]
        enforce_minimum: Option<bool>,
        kdf: Option<serde_json::Value>,
    }

    if input.is_null()
        || password.is_null()
        || params.is_null()
        || out.is_null()
        || out_len.is_null()
        || input_len > isize::MAX as usize
        || password_len > isize::MAX as usize
        || params_len > isize::MAX as usize
        || operation > 3
    {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let Ok(parsed) = serde_json::from_slice::<BackupParams>(unsafe {
        slice::from_raw_parts(params, params_len)
    }) else {
        return -1;
    };
    let input = unsafe { slice::from_raw_parts(input, input_len) };
    let password = unsafe { slice::from_raw_parts(password, password_len) };
    let result = match operation {
        1 => encrypted_backup::open_manual(input, password, parsed.enforce_minimum.unwrap_or(true)),
        2 => {
            let Some(kdf) = parsed.kdf else {
                return -1;
            };
            let Ok(kdf) = serde_json::to_vec(&kdf) else {
                return -1;
            };
            encrypted_backup::seal_auto_v2(input, password, &kdf)
        }
        3 => {
            encrypted_backup::open_auto_v2(input, password, parsed.enforce_minimum.unwrap_or(true))
        }
        _ => {
            let (Some(memory_kib), Some(iterations), Some(parallelism)) =
                (parsed.memory_kib, parsed.iterations, parsed.parallelism)
            else {
                return -1;
            };
            let salt = match parsed.salt {
                Some(encoded) => {
                    use base64::Engine;
                    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(encoded)
                    else {
                        return -1;
                    };
                    Some(zeroize::Zeroizing::new(bytes))
                }
                None => None,
            };
            encrypted_backup::seal_manual(
                input,
                password,
                encrypted_backup::KdfOptions {
                    memory_kib,
                    iterations,
                    parallelism,
                    salt: salt.as_deref().map(Vec::as_slice),
                    enforce_minimum: parsed.enforce_minimum.unwrap_or(true),
                },
            )
        }
    };
    match result {
        Ok(bytes) => {
            unsafe { return_buffer(bytes, out, out_len) };
            0
        }
        Err(BackupError::InvalidFormat) => 1,
        Err(BackupError::WeakKdfParameters) => 2,
        Err(BackupError::LimitExceeded) => 3,
        Err(BackupError::AuthenticationFailed) => 4,
        Err(BackupError::DerivationFailed | BackupError::RandomUnavailable) => 5,
    }
}

/// # Safety
/// Buffer and output slots follow the same rules as safecode_decrypt_sic_v1.
/// Free returned bytes with safecode_release_sic_v1.
#[cfg(feature = "vault-sqlite")]
#[no_mangle]
pub unsafe extern "C" fn safecode_sqlite_items_v1(
    path: *const u8,
    path_len: usize,
    request: *const u8,
    request_len: usize,
    operation: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    use crate::sqlite_vault::{self, AttachmentRow, FolderRow, ItemRow, VaultReadError, VaultRow};
    use std::path::Path;
    if path.is_null()
        || request.is_null()
        || out.is_null()
        || out_len.is_null()
        || path_len > isize::MAX as usize
        || request_len > isize::MAX as usize
    {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        out_len.write(0);
    }
    let Ok(header) = std::str::from_utf8(unsafe { slice::from_raw_parts(path, path_len) }) else {
        return -1;
    };
    let path = Path::new(header);
    let request = unsafe { slice::from_raw_parts(request, request_len) };
    let result = match operation {
        0 => sqlite_vault::list_items(path)
            .and_then(|rows| serde_json::to_vec(&rows).map_err(|_| VaultReadError::InvalidBox)),
        1 => {
            let Ok((item, queued_at)) = serde_json::from_slice::<(ItemRow, i64)>(request) else {
                return -1;
            };
            sqlite_vault::upsert_item(path, item, queued_at).map(|()| Vec::new())
        }
        2 => {
            let Ok(ids) = serde_json::from_slice::<Vec<String>>(request) else {
                return -1;
            };
            sqlite_vault::purge_items(path, &ids).map(|()| Vec::new())
        }
        3 => sqlite_vault::prepare_schema(path).map(|()| Vec::new()),
        4 => sqlite_vault::begin_items(path).map(|id| id.to_string().into_bytes()),
        5 => {
            let Ok((id, item, queued_at)) = serde_json::from_slice::<(u64, ItemRow, i64)>(request)
            else {
                return -1;
            };
            sqlite_vault::with_items(id, |conn| sqlite_vault::write_item(conn, item, queued_at))
                .map(|()| Vec::new())
        }
        6 => {
            let Ok((id, row, replace)) = serde_json::from_str::<(u64, AttachmentRow, bool)>(header)
            else {
                return -1;
            };
            sqlite_vault::with_items(id, |conn| {
                sqlite_vault::insert_attachment(conn, row, request, replace)
            })
            .map(|()| Vec::new())
        }
        7 => {
            let Ok((id, item, attachment)) =
                serde_json::from_slice::<(u64, String, String)>(request)
            else {
                return -1;
            };
            sqlite_vault::with_items(id, |conn| {
                sqlite_vault::delete_attachment(conn, &item, &attachment)
            })
            .map(|()| Vec::new())
        }
        8 => {
            let Ok((id, commit)) = serde_json::from_slice::<(u64, bool)>(request) else {
                return -1;
            };
            sqlite_vault::finish_items(id, commit).map(|()| Vec::new())
        }
        9 | 10 => {
            let Ok(id) = serde_json::from_slice::<String>(request) else {
                return -1;
            };
            if operation == 9 {
                sqlite_vault::read_attachment(path, &id)
            } else {
                sqlite_vault::has_attachment(path, &id).map(|yes| {
                    if yes {
                        b"true".to_vec()
                    } else {
                        b"false".to_vec()
                    }
                })
            }
        }
        11 => {
            let Ok((id, row)) = serde_json::from_slice::<(u64, VaultRow)>(request) else {
                return -1;
            };
            sqlite_vault::with_items(id, |conn| sqlite_vault::insert_vault(conn, row))
                .map(|()| Vec::new())
        }
        12 => {
            let Ok((id, row)) = serde_json::from_slice::<(u64, FolderRow)>(request) else {
                return -1;
            };
            sqlite_vault::with_items(id, |conn| sqlite_vault::insert_folder(conn, row))
                .map(|()| Vec::new())
        }
        13 => {
            let Ok((id, change)) =
                serde_json::from_slice::<(u64, sqlite_vault::StructureChange)>(request)
            else {
                return -1;
            };
            sqlite_vault::with_items(id, |conn| sqlite_vault::write_structure(conn, change))
                .map(|()| Vec::new())
        }
        14 => sqlite_vault::read_contents(path).map(|rows| rows.to_string().into_bytes()),
        15 => {
            let Ok(key) = serde_json::from_slice::<Option<String>>(request) else {
                return -1;
            };
            sqlite_vault::read_metadata(path, key.as_deref())
                .map(|rows| serde_json::json!(rows).to_string().into_bytes())
        }
        16 => {
            let Ok((key, value)) = serde_json::from_slice::<(String, Option<String>)>(request)
            else {
                return -1;
            };
            sqlite_vault::write_metadata(path, &key, value.as_deref()).map(|()| Vec::new())
        }
        17 => sqlite_vault::list_purged_ids(path)
            .map(|ids| serde_json::json!(ids).to_string().into_bytes()),
        18 => sqlite_vault::erase_local_data(path).map(|()| Vec::new()),
        19 => sqlite_vault::increment_unlock_failures(path)
            .map(|count| count.to_string().into_bytes()),
        20 => {
            #[derive(serde::Deserialize)]
            struct KeyMetadataUpdate {
                expected: std::collections::HashMap<String, Option<String>>,
                updates: std::collections::HashMap<String, String>,
                vault: Option<VaultRow>,
            }
            let Ok(change) = serde_json::from_slice::<KeyMetadataUpdate>(request) else {
                return -1;
            };
            sqlite_vault::commit_key_metadata(path, change.expected, change.updates, change.vault)
                .map(|()| Vec::new())
        }
        21 => {
            let Ok((key, expected, value)) =
                serde_json::from_slice::<(String, Option<String>, String)>(request)
            else {
                return -1;
            };
            match sqlite_vault::commit_key_metadata(
                path,
                [(key.clone(), expected)].into(),
                [(key, value)].into(),
                None,
            ) {
                Ok(()) => Ok(b"true".to_vec()),
                Err(VaultReadError::StaleKeyMetadata) => Ok(b"false".to_vec()),
                Err(error) => Err(error),
            }
        }
        _ => return -1,
    };
    match result {
        Ok(bytes) => {
            unsafe { return_buffer(bytes, out, out_len) };
            0
        }
        Err(VaultReadError::Purged) => 2,
        Err(VaultReadError::Schema(_)) => 3,
        Err(VaultReadError::UnrecognizedSchema) => 5,
        Err(VaultReadError::StaleKeyMetadata) => 6,
        Err(VaultReadError::Sqlite(rusqlite::Error::SqliteFailure(error, _)))
            if matches!(
                error.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            ) =>
        {
            4
        }
        Err(_) => 1,
    }
}

/// Derives authentication and master-encryption keys into one 64-byte output.
///
/// The password, salt, optional Secret Key and UTF-8 account ID are passed
/// separately to avoid exposing derived material in a JSON structure.
///
/// # Safety
/// Every pointer must be valid for its specified length. Empty optional
/// buffers still require a non-null pointer; the output must be 64 writable
/// bytes and must not overlap any input.
#[no_mangle]
pub unsafe extern "C" fn safecode_derive_master_key_v1(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    secret_key: *const u8,
    secret_key_len: usize,
    account_id: *const u8,
    account_id_len: usize,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    enforce_minimum: u32,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    if out_len != master_key::MASTER_MATERIAL_BYTES
        || password.is_null()
        || salt.is_null()
        || secret_key.is_null()
        || account_id.is_null()
        || out.is_null()
        || password_len > isize::MAX as usize
        || salt_len > isize::MAX as usize
        || secret_key_len > isize::MAX as usize
        || account_id_len > isize::MAX as usize
        || enforce_minimum > 1
    {
        return 1;
    }
    unsafe { out.write_bytes(0, out_len) };
    let password = unsafe { slice::from_raw_parts(password, password_len) };
    let salt = unsafe { slice::from_raw_parts(salt, salt_len) };
    let secret_key = unsafe { slice::from_raw_parts(secret_key, secret_key_len) };
    let account_id = unsafe { slice::from_raw_parts(account_id, account_id_len) };
    let result = master_key::derive_master_key(
        password,
        salt,
        (!secret_key.is_empty()).then_some(secret_key),
        account_id,
        memory_kib,
        iterations,
        parallelism,
        enforce_minimum == 1,
    );
    match result {
        Ok(derived) => {
            unsafe { out.copy_from_nonoverlapping(derived.as_ptr(), derived.len()) };
            0
        }
        Err(master_key::MasterKeyError::InvalidInput) => 1,
        Err(master_key::MasterKeyError::WeakKdfParameters) => 2,
        Err(master_key::MasterKeyError::DerivationFailed) => 3,
    }
}

/// # Safety
/// The pair must come from a successful native buffer operation
/// and must not have been released before.
#[no_mangle]
pub unsafe extern "C" fn safecode_release_sic_v1(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        let mut buffer = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
        buffer.as_mut().zeroize();
    }
}
