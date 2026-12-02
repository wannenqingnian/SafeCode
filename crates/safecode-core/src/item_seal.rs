use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Serialize;
use zeroize::Zeroize;

use crate::crypto::{self, AeadAlgorithm};

#[derive(Debug)]
pub enum SealError {
    InvalidInput,
    Crypto(crypto::CryptoError),
    Serialization,
}

/// AAD binding an item key to its vault and item identifiers.
pub fn item_key_aad(vault_id: &str, item_id: &str) -> String {
    format!("safecode:v2:item_key:{vault_id}:{item_id}")
}

/// AAD binding an item payload to its vault and item identifiers.
pub fn item_payload_aad(vault_id: &str, item_id: &str) -> String {
    format!("safecode:v2:item_payload:{vault_id}:{item_id}")
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EncryptedBox {
    v: u8,
    alg: &'static str,
    n: String,
    c: String,
    t: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SealedItem {
    pub encrypted_item_key: String,
    pub encrypted_payload: String,
    pub aad_version: u8,
}

fn encode_box(
    algorithm: AeadAlgorithm,
    nonce: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<String, SealError> {
    let box_json = EncryptedBox {
        v: 1,
        alg: match algorithm {
            AeadAlgorithm::XChaCha20Poly1305 => "xchacha20-poly1305",
            AeadAlgorithm::Aes256Gcm => "aes-256-gcm",
        },
        n: STANDARD.encode(nonce),
        c: STANDARD.encode(ciphertext),
        t: STANDARD.encode(tag),
    };
    serde_json::to_string(&box_json).map_err(|_| SealError::Serialization)
}

fn seal_box(
    algorithm: AeadAlgorithm,
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<String, SealError> {
    let mut nonce = vec![0u8; algorithm.nonce_len()];
    crypto::random_bytes(&mut nonce).map_err(SealError::Crypto)?;
    let mut data = plaintext.to_vec();
    let tag = crypto::seal(algorithm, key, &nonce, aad, &mut data).map_err(SealError::Crypto)?;
    let encoded = encode_box(algorithm, &nonce, &data, &tag);
    nonce.zeroize();
    data.zeroize();
    encoded
}

/// Seals a vault item into its encrypted envelope.
/// The item key is wrapped with the vault key and the payload is encrypted
/// with the item key; both are bound to the vault and item identifiers.
pub fn seal_item(
    vault_id: &str,
    item_id: &str,
    vault_key: &[u8; 32],
    payload_json: &[u8],
    algorithm: AeadAlgorithm,
) -> Result<SealedItem, SealError> {
    if vault_id.is_empty() || item_id.is_empty() {
        return Err(SealError::InvalidInput);
    }
    let mut item_key = [0u8; 32];
    crypto::random_bytes(&mut item_key).map_err(SealError::Crypto)?;

    let key_aad = item_key_aad(vault_id, item_id);
    let payload_aad = item_payload_aad(vault_id, item_id);
    let wrapped = seal_box(algorithm, vault_key, key_aad.as_bytes(), &item_key);
    let sealed_payload = seal_box(algorithm, &item_key, payload_aad.as_bytes(), payload_json);
    item_key.zeroize();
    Ok(SealedItem {
        encrypted_item_key: wrapped?,
        encrypted_payload: sealed_payload?,
        aad_version: 2,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::open;

    fn decode_box(encoded: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let value: serde_json::Value = serde_json::from_str(encoded).unwrap();
        assert_eq!(value["v"], 1);
        (
            STANDARD.decode(value["n"].as_str().unwrap()).unwrap(),
            STANDARD.decode(value["c"].as_str().unwrap()).unwrap(),
            STANDARD.decode(value["t"].as_str().unwrap()).unwrap(),
        )
    }

    #[test]
    fn sealed_item_round_trips_with_the_original_aad() {
        let vault_key = [7u8; 32];
        let sealed = seal_item(
            "vault",
            "item",
            &vault_key,
            br#"{"title":"demo"}"#,
            AeadAlgorithm::XChaCha20Poly1305,
        )
        .unwrap();
        assert_eq!(sealed.aad_version, 2);

        let (nonce, mut data, tag) = decode_box(&sealed.encrypted_item_key);
        let key_aad = b"safecode:v2:item_key:vault:item";
        open(
            AeadAlgorithm::XChaCha20Poly1305,
            &vault_key,
            &nonce,
            key_aad,
            &mut data,
            &tag,
        )
        .unwrap();
        assert_eq!(data.len(), 32);

        let item_key: [u8; 32] = data.try_into().unwrap();
        let (nonce, mut data, tag) = decode_box(&sealed.encrypted_payload);
        let payload_aad = b"safecode:v2:item_payload:vault:item";
        open(
            AeadAlgorithm::XChaCha20Poly1305,
            &item_key,
            &nonce,
            payload_aad,
            &mut data,
            &tag,
        )
        .unwrap();
        assert_eq!(data, br#"{"title":"demo"}"#);
    }

    #[test]
    fn sealed_item_rejects_a_foreign_item_id() {
        let vault_key = [7u8; 32];
        let sealed = seal_item(
            "vault",
            "item",
            &vault_key,
            br#"{"title":"demo"}"#,
            AeadAlgorithm::XChaCha20Poly1305,
        )
        .unwrap();
        let (nonce, mut data, tag) = decode_box(&sealed.encrypted_item_key);
        let wrong_aad = b"safecode:v2:item_key:vault:other";
        assert!(open(
            AeadAlgorithm::XChaCha20Poly1305,
            &vault_key,
            &nonce,
            wrong_aad,
            &mut data,
            &tag,
        )
        .is_err());
    }
}
