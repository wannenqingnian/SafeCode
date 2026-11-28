use argon2::{Algorithm, Argon2, Params, Version};
use std::slice;
use zeroize::Zeroize;

/// SafeCode Native Rust Cryptographic Core (C-ABI FFI for Android/iOS/Desktop)
///
/// Exported C-ABI function for hardware-speed Argon2id key derivation (~0.3s on arm64 vs ~6s in pure Dart).
/// Returns:
///   0  -> success
///  -1  -> invalid pointer or length
///  -2  -> invalid Argon2id parameters
///  -3  -> Argon2id derivation failed
#[no_mangle]
pub extern "C" fn safecode_argon2id_derive(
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
    if salt_len < 8 || out_len < 16 || out_len > 128 {
        return -1;
    }

    let password = unsafe { slice::from_raw_parts(password_ptr, password_len) };
    let salt = unsafe { slice::from_raw_parts(salt_ptr, salt_len) };
    let out = unsafe { slice::from_raw_parts_mut(out_ptr, out_len) };

    let params = match Params::new(memory_kib, iterations, parallelism, Some(out_len)) {
        Ok(p) => p,
        Err(_) => return -2,
    };
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut tmp = vec![0u8; out_len];
    let res = argon2.hash_password_into(password, salt, &mut tmp);
    match res {
        Ok(()) => {
            out.copy_from_slice(&tmp);
            tmp.zeroize();
            0
        }
        Err(_) => {
            tmp.zeroize();
            -3
        }
    }
}

/// Returns native core ABI version (1) for runtime FFI availability check.
#[no_mangle]
pub extern "C" fn safecode_core_abi_version() -> i32 {
    1
}
