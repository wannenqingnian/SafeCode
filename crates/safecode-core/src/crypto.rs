use aes_gcm::{Aes256Gcm, Nonce};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const TAG_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AeadAlgorithm {
    XChaCha20Poly1305 = 1,
    Aes256Gcm = 2,
}

impl AeadAlgorithm {
    pub fn from_id(id: u32) -> Option<Self> {
        match id {
            1 => Some(Self::XChaCha20Poly1305),
            2 => Some(Self::Aes256Gcm),
            _ => None,
        }
    }

    pub fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => 24,
            Self::Aes256Gcm => 12,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    InvalidInput,
    AuthenticationFailed,
}

pub fn seal(
    algorithm: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
) -> Result<[u8; TAG_LEN], CryptoError> {
    if key.len() != 32 || nonce.len() != algorithm.nonce_len() {
        return Err(CryptoError::InvalidInput);
    }
    let tag = match algorithm {
        AeadAlgorithm::XChaCha20Poly1305 => XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| CryptoError::InvalidInput)?
            .encrypt_in_place_detached(XNonce::from_slice(nonce), aad, data),
        AeadAlgorithm::Aes256Gcm => Aes256Gcm::new_from_slice(key)
            .map_err(|_| CryptoError::InvalidInput)?
            .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, data),
    }
    .map_err(|_| CryptoError::InvalidInput)?;
    Ok(tag.into())
}

pub fn open(
    algorithm: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> Result<(), CryptoError> {
    if key.len() != 32 || nonce.len() != algorithm.nonce_len() || tag.len() != TAG_LEN {
        return Err(CryptoError::InvalidInput);
    }
    let result = match algorithm {
        AeadAlgorithm::XChaCha20Poly1305 => XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| CryptoError::InvalidInput)?
            .decrypt_in_place_detached(XNonce::from_slice(nonce), aad, data, tag.into()),
        AeadAlgorithm::Aes256Gcm => Aes256Gcm::new_from_slice(key)
            .map_err(|_| CryptoError::InvalidInput)?
            .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, data, tag.into()),
    };
    result.map_err(|_| {
        data.zeroize();
        CryptoError::AuthenticationFailed
    })
}

pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, &mut key)
        .expect("32 bytes are within HKDF-SHA256's output limit");
    key
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    sha2::Sha512::digest(data).into()
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn sha256_file(path: &std::path::Path, expected_len: u64) -> std::io::Result<[u8; 32]> {
    use std::{
        fs::File,
        io::{self, Read},
    };

    const MAX_BYTES: u64 = 512 * 1024 * 1024;
    let invalid_length = || io::Error::new(io::ErrorKind::InvalidData, "wrong update file size");
    if !(1..=MAX_BYTES).contains(&expected_len) {
        return Err(invalid_length());
    }
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != expected_len {
        return Err(invalid_length());
    }
    let mut digest = Sha256::new();
    let copied = io::copy(&mut file.take(expected_len + 1), &mut digest)?;
    if copied != expected_len {
        return Err(invalid_length());
    }
    Ok(digest.finalize().into())
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    sha1::Sha1::digest(data).into()
}

pub fn derive_extension_key(password: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut key = [0; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, 200_000, &mut key);
    key
}

pub fn ed25519_public(seed: &[u8]) -> Result<[u8; 32], CryptoError> {
    let seed = seed.try_into().map_err(|_| CryptoError::InvalidInput)?;
    Ok(SigningKey::from_bytes(seed).verifying_key().to_bytes())
}

pub fn ed25519_sign(seed: &[u8], message: &[u8]) -> Result<[u8; 64], CryptoError> {
    let seed = seed.try_into().map_err(|_| CryptoError::InvalidInput)?;
    Ok(SigningKey::from_bytes(seed).sign(message).to_bytes())
}

pub fn ed25519_verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, CryptoError> {
    let key = public_key
        .try_into()
        .map_err(|_| CryptoError::InvalidInput)?;
    let signature = Signature::from_slice(signature).map_err(|_| CryptoError::InvalidInput)?;
    let Ok(key) = VerifyingKey::from_bytes(key) else {
        return Ok(false);
    };
    Ok(key.verify_strict(message, &signature).is_ok())
}

pub fn x25519_public(seed: &[u8]) -> Result<[u8; 32], CryptoError> {
    let scalar = seed.try_into().map_err(|_| CryptoError::InvalidInput)?;
    Ok(x25519_dalek::x25519(
        scalar,
        x25519_dalek::X25519_BASEPOINT_BYTES,
    ))
}

pub fn x25519_keypair(seed: &[u8]) -> Result<([u8; 32], [u8; 32]), CryptoError> {
    let mut private: [u8; 32] = seed.try_into().map_err(|_| CryptoError::InvalidInput)?;
    let public = x25519_public(&private)?;
    private[0] &= 248;
    private[31] = (private[31] & 127) | 64;
    Ok((private, public))
}

pub fn derive_bridge_key(
    seed: &[u8],
    peer: &[u8],
    pairing_code: &[u8],
) -> Result<[u8; 32], CryptoError> {
    use subtle::ConstantTimeEq;
    use zeroize::Zeroizing;

    if pairing_code.len() != 6 || !pairing_code.iter().all(u8::is_ascii_digit) {
        return Err(CryptoError::InvalidInput);
    }
    let scalar = seed.try_into().map_err(|_| CryptoError::InvalidInput)?;
    let point = peer.try_into().map_err(|_| CryptoError::InvalidInput)?;
    let shared = Zeroizing::new(x25519_dalek::x25519(scalar, point));
    if bool::from(shared.ct_eq(&[0; 32])) {
        return Err(CryptoError::InvalidInput);
    }
    Ok(hkdf_sha256(&*shared, pairing_code, b"safecode-bridge-v1"))
}

#[derive(Debug)]
pub enum Argon2Error {
    InvalidLength,
    InvalidParams,
    DerivationFailed,
}

pub fn argon2id_into(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    out: &mut [u8],
) -> Result<(), Argon2Error> {
    use argon2::{Algorithm, Argon2, Params, Version};
    if salt.len() < 8 || !(16..=128).contains(&out.len()) {
        return Err(Argon2Error::InvalidLength);
    }
    let params = Params::new(memory_kib, iterations, parallelism, Some(out.len()))
        .map_err(|_| Argon2Error::InvalidParams)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, out)
        .map_err(|_| {
            out.zeroize();
            Argon2Error::DerivationFailed
        })
}

/// Fills a buffer with cryptographically secure random bytes.
pub fn random_bytes(out: &mut [u8]) -> Result<(), CryptoError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        getrandom::fill(out).map_err(|_| CryptoError::InvalidInput)
    }
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::prelude::*;
        #[wasm_bindgen(
            inline_js = "export function safecode_random_bytes(len) { const out = new Uint8Array(len); crypto.getRandomValues(out); return out; }"
        )]
        extern "C" {
            #[wasm_bindgen(js_name = "safecode_random_bytes")]
            fn safecode_random_bytes(len: usize) -> Vec<u8>;
        }
        let random = safecode_random_bytes(out.len());
        if random.len() != out.len() {
            return Err(CryptoError::InvalidInput);
        }
        out.copy_from_slice(&random);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_and_identity_keys_match_known_vectors() {
        assert_eq!(
            hex::encode(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let ed_seed =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap();
        let public = ed25519_public(&ed_seed).unwrap();
        assert_eq!(
            hex::encode(public),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let signature = ed25519_sign(&ed_seed, b"").unwrap();
        assert_eq!(
            hex::encode(signature),
            concat!(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            )
        );
        assert_eq!(ed25519_verify(&public, b"", &signature), Ok(true));
        assert_eq!(ed25519_verify(&public, b"modified", &signature), Ok(false));

        let x_seed =
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap();
        let (private, public) = x25519_keypair(&x_seed).unwrap();
        assert_eq!(private[0] & 7, 0);
        assert_eq!(private[31] & 0xc0, 0x40);
        assert_eq!(
            hex::encode(public),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(x25519_public(&private), Ok(public));
    }

    #[test]
    fn rfc5869_test_case_one_first_32_bytes() {
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0..=12).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        assert_eq!(
            hex::encode(hkdf_sha256(&ikm, &salt, &info)),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
    }

    #[test]
    fn rfc4231_hmac_sha256() {
        assert_eq!(
            hex::encode(hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn sha1_matches_known_vectors() {
        assert_eq!(
            hex::encode(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex::encode(sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
    }

    #[test]
    fn both_algorithms_authenticate_aad_and_handle_empty_messages() {
        for algorithm in [AeadAlgorithm::XChaCha20Poly1305, AeadAlgorithm::Aes256Gcm] {
            let key = [7; 32];
            let nonce = vec![9; algorithm.nonce_len()];
            for plain in [&b""[..], &b"synthetic-vault-data"[..]] {
                let mut ciphertext = plain.to_vec();
                let tag = seal(algorithm, &key, &nonce, b"item-1", &mut ciphertext).unwrap();
                let mut forged = ciphertext.clone();
                assert_eq!(
                    open(algorithm, &key, &nonce, b"item-2", &mut forged, &tag),
                    Err(CryptoError::AuthenticationFailed)
                );
                assert!(forged.iter().all(|byte| *byte == 0));
                open(algorithm, &key, &nonce, b"item-1", &mut ciphertext, &tag).unwrap();
                assert_eq!(ciphertext, plain);
            }
        }
    }
}
