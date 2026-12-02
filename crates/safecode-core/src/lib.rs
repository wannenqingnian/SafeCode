pub mod cloud_sync;
pub mod crypto;
pub mod encrypted_backup;
pub mod general_import;
pub mod item_seal;
pub mod kdbx_crypto;
pub mod kdbx_header;
pub mod kdbx_import;
pub mod kdbx_stream;
pub mod kdbx_xml;
pub mod master_key;
pub mod onepux;
pub mod passkey;
pub mod password_generator;
pub mod recovery_key;
pub mod safeincloud;
pub mod safeincloud_import;
pub mod safeincloud_parser;
pub mod security_audit;
#[cfg(all(feature = "vault-sqlite", not(target_arch = "wasm32")))]
pub mod sqlite_vault;
pub mod totp;
#[cfg(not(target_arch = "wasm32"))]
mod vault_ffi;
pub mod vault_snapshot;

use std::slice;
use zeroize::Zeroizing;

/// SafeCode Native Rust Cryptographic Core (C-ABI FFI for Android/iOS/Desktop)
///
/// Exported C-ABI function for hardware-speed Argon2id key derivation (~0.3s on arm64 vs ~6s in pure Dart).
/// Returns:
///   0  -> success
///  -1  -> invalid pointer or length
///  -2  -> invalid Argon2id parameters
///  -3  -> Argon2id derivation failed
///
/// # Safety
/// Input pointers must be readable and the output writable for their specified lengths.
/// Output may not alias either input.
#[no_mangle]
pub unsafe extern "C" fn safecode_argon2id_derive(
    password_ptr: *const u8,
    password_len: usize,
    salt_ptr: *const u8,
    salt_len: usize,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    out_ptr: *mut u8,
    out_len: usize,
) -> i32 {
    if password_ptr.is_null() || salt_ptr.is_null() || out_ptr.is_null() {
        return -1;
    }
    if salt_len < 8
        || !(16..=128).contains(&out_len)
        || password_len > isize::MAX as usize
        || salt_len > isize::MAX as usize
    {
        return -1;
    }

    let password = unsafe { slice::from_raw_parts(password_ptr, password_len) };
    let salt = unsafe { slice::from_raw_parts(salt_ptr, salt_len) };
    let out = unsafe { slice::from_raw_parts_mut(out_ptr, out_len) };

    let mut tmp = Zeroizing::new(vec![0u8; out_len]);
    match crypto::argon2id_into(
        password,
        salt,
        memory_kib,
        iterations,
        parallelism,
        &mut tmp,
    ) {
        Ok(()) => {
            out.copy_from_slice(&tmp);
            0
        }
        Err(crypto::Argon2Error::InvalidLength) => -1,
        Err(crypto::Argon2Error::InvalidParams) => -2,
        Err(crypto::Argon2Error::DerivationFailed) => -3,
    }
}

/// Returns native core ABI version (1) for runtime FFI availability check.
#[no_mangle]
pub extern "C" fn safecode_core_abi_version() -> i32 {
    1
}
