use crate::crypto::{sha256, CryptoError};
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncrypt, KeyInit, KeyIvInit};
use chacha20::cipher::{StreamCipher, StreamCipherSeek};
use zeroize::Zeroizing;

pub fn aes_kdf(composite: &[u8], seed: &[u8], rounds: u64) -> Result<[u8; 32], CryptoError> {
    if composite.len() != 32 || !(1..=2_000_000).contains(&rounds) {
        return Err(CryptoError::InvalidInput);
    }
    let aes = aes::Aes256::new_from_slice(seed).map_err(|_| CryptoError::InvalidInput)?;
    let mut blocks = Zeroizing::new([0u8; 32]);
    blocks.copy_from_slice(composite);
    for _ in 0..rounds {
        for block in blocks.chunks_exact_mut(16) {
            aes.encrypt_block(block.into());
        }
    }
    Ok(sha256(&*blocks))
}

pub fn decrypt_aes(ciphertext: &[u8], key: &[u8], iv: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv)
        .map_err(|_| CryptoError::InvalidInput)?;
    let mut data = Zeroizing::new(ciphertext.to_vec());
    let plain = cipher
        .decrypt_padded_mut::<Pkcs7>(&mut data)
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(plain.to_vec())
}

pub fn chacha_at(
    data: &[u8],
    key: &[u8],
    nonce: &[u8],
    offset: u64,
) -> Result<Vec<u8>, CryptoError> {
    let cipher =
        chacha20::ChaCha20::new_from_slices(key, nonce).map_err(|_| CryptoError::InvalidInput)?;
    stream_at(data, cipher, offset)
}

pub fn salsa_at(
    data: &[u8],
    key: &[u8],
    nonce: &[u8],
    offset: u64,
) -> Result<Vec<u8>, CryptoError> {
    let cipher =
        salsa20::Salsa20::new_from_slices(key, nonce).map_err(|_| CryptoError::InvalidInput)?;
    stream_at(data, cipher, offset)
}

fn stream_at(
    data: &[u8],
    mut cipher: impl StreamCipher + StreamCipherSeek,
    offset: u64,
) -> Result<Vec<u8>, CryptoError> {
    cipher
        .try_seek(offset)
        .map_err(|_| CryptoError::InvalidInput)?;
    let mut output = Zeroizing::new(data.to_vec());
    cipher
        .try_apply_keystream(&mut output)
        .map_err(|_| CryptoError::InvalidInput)?;
    Ok(std::mem::take(&mut *output))
}
