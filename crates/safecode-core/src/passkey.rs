use crate::crypto::{random_bytes, sha256, CryptoError};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use p256::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    elliptic_curve::sec1::ToEncodedPoint,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
    SecretKey,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const SPKI_PREFIX: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

#[derive(Debug, PartialEq, Eq)]
pub enum WebAuthnError {
    InvalidInput,
    Crypto,
    Serialization,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRequest {
    rp_id: String,
    origin: String,
    challenge: String,
    user_handle: String,
    username: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignRequest {
    rp_id: String,
    origin: String,
    challenge: String,
    credential_id: String,
    user_handle: String,
    private_key_pkcs8: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateOutput {
    credential_id: String,
    private_key_pkcs8: String,
    user_handle: String,
    username: String,
    rp_id: String,
    response: BTreeMap<&'static str, Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignOutput {
    credential_id: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    authenticator_data: String,
    signature: String,
    user_handle: String,
}

/// Returns the 65-byte uncompressed public point followed by PKCS#8 DER.
pub fn generate_p256_keypair() -> Result<Vec<u8>, CryptoError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    let key = loop {
        random_bytes(&mut *bytes)?;
        if let Ok(key) = SecretKey::from_slice(&*bytes) {
            break key;
        }
    };
    let public = key.public_key().to_encoded_point(false);
    let private = key.to_pkcs8_der().map_err(|_| CryptoError::InvalidInput)?;
    let mut result = Vec::with_capacity(public.as_bytes().len() + private.as_bytes().len());
    result.extend_from_slice(public.as_bytes());
    result.extend_from_slice(private.as_bytes());
    Ok(result)
}

pub fn sign_es256(pkcs8: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let signer = SigningKey::from_pkcs8_der(pkcs8).map_err(|_| CryptoError::InvalidInput)?;
    let signature: Signature = signer
        .try_sign(message)
        .map_err(|_| CryptoError::InvalidInput)?;
    Ok(signature.to_der().as_bytes().to_vec())
}

pub fn create_webauthn_credential_json(request: &[u8]) -> Result<Vec<u8>, WebAuthnError> {
    let request = serde_json::from_slice::<CreateRequest>(request)
        .map_err(|_| WebAuthnError::InvalidInput)?;
    validate_web_inputs(
        &request.rp_id,
        &request.origin,
        &request.challenge,
        Some(&request.user_handle),
    )?;
    if request.username.is_empty() || request.username.len() > 1024 {
        return Err(WebAuthnError::InvalidInput);
    }
    let decoded_user_handle = decode_base64url(&request.user_handle, 1, 64)?;
    let mut credential_id = [0u8; 32];
    random_bytes(&mut credential_id).map_err(|_| WebAuthnError::Crypto)?;
    let pair = Zeroizing::new(generate_p256_keypair().map_err(|_| WebAuthnError::Crypto)?);
    if pair.len() < 65 + 32 {
        return Err(WebAuthnError::Crypto);
    }
    let public_point = &pair[..65];
    let private_pkcs8 = &pair[65..];
    let client_data = client_data_json("webauthn.create", &request.challenge, &request.origin)?;
    let mut auth_data = vec![0u8; 37];
    auth_data[..32].copy_from_slice(&sha256(request.rp_id.to_lowercase().as_bytes()));
    auth_data[32] = 0x5d;
    auth_data.extend_from_slice(&[0u8; 16]);
    auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&credential_id);
    append_cose_public_key(&mut auth_data, public_point)?;

    let attestation = attestation_object(&auth_data)?;
    let mut response = BTreeMap::new();
    response.insert(
        "credentialId",
        Value::String(URL_SAFE_NO_PAD.encode(credential_id)),
    );
    response.insert(
        "clientDataJSON",
        Value::String(URL_SAFE_NO_PAD.encode(client_data)),
    );
    response.insert(
        "authenticatorData",
        Value::String(URL_SAFE_NO_PAD.encode(auth_data)),
    );
    response.insert(
        "attestationObject",
        Value::String(URL_SAFE_NO_PAD.encode(attestation)),
    );
    response.insert(
        "publicKeySpki",
        Value::String(URL_SAFE_NO_PAD.encode(encode_spki(public_point)?)),
    );
    response.insert("publicKeyAlgorithm", Value::Number((-7).into()));

    serde_json::to_vec(&CreateOutput {
        credential_id: URL_SAFE_NO_PAD.encode(credential_id),
        private_key_pkcs8: URL_SAFE_NO_PAD.encode(private_pkcs8),
        user_handle: URL_SAFE_NO_PAD.encode(decoded_user_handle),
        username: request.username,
        rp_id: request.rp_id,
        response,
    })
    .map_err(|_| WebAuthnError::Serialization)
}

pub fn create_webauthn_assertion_json(request: &[u8]) -> Result<Vec<u8>, WebAuthnError> {
    let request =
        serde_json::from_slice::<SignRequest>(request).map_err(|_| WebAuthnError::InvalidInput)?;
    validate_web_inputs(
        &request.rp_id,
        &request.origin,
        &request.challenge,
        Some(&request.user_handle),
    )?;
    decode_base64url(&request.credential_id, 1, 1024)?;
    decode_base64url(&request.user_handle, 1, 64)?;
    let private_key = Zeroizing::new(decode_base64url(&request.private_key_pkcs8, 32, 4096)?);
    let client_data = client_data_json("webauthn.get", &request.challenge, &request.origin)?;
    let mut auth_data = vec![0u8; 37];
    auth_data[..32].copy_from_slice(&sha256(request.rp_id.to_lowercase().as_bytes()));
    auth_data[32] = 0x1d;
    let mut message = Zeroizing::new(auth_data.clone());
    message.extend_from_slice(&sha256(&client_data));
    let signature = sign_es256(&private_key, &message).map_err(|_| WebAuthnError::Crypto)?;

    serde_json::to_vec(&SignOutput {
        credential_id: request.credential_id,
        client_data_json: URL_SAFE_NO_PAD.encode(client_data),
        authenticator_data: URL_SAFE_NO_PAD.encode(auth_data),
        signature: URL_SAFE_NO_PAD.encode(signature),
        user_handle: request.user_handle,
    })
    .map_err(|_| WebAuthnError::Serialization)
}

fn validate_web_inputs(
    rp_id: &str,
    origin: &str,
    challenge: &str,
    user_handle: Option<&str>,
) -> Result<(), WebAuthnError> {
    if rp_id.is_empty()
        || rp_id.len() > 253
        || rp_id.chars().any(char::is_whitespace)
        || origin.is_empty()
        || origin.len() > 2048
        || !origin.starts_with("https://")
        || origin.chars().any(char::is_whitespace)
    {
        return Err(WebAuthnError::InvalidInput);
    }
    decode_base64url(challenge, 16, 1024)?;
    if let Some(value) = user_handle {
        decode_base64url(value, 1, 64)?;
    }
    Ok(())
}

fn decode_base64url(input: &str, min: usize, max: usize) -> Result<Vec<u8>, WebAuthnError> {
    if input.is_empty() || input.len() > ((max * 8 + 5) / 6) {
        return Err(WebAuthnError::InvalidInput);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|_| WebAuthnError::InvalidInput)?;
    if decoded.len() < min || decoded.len() > max || URL_SAFE_NO_PAD.encode(&decoded) != input {
        return Err(WebAuthnError::InvalidInput);
    }
    Ok(decoded)
}

fn client_data_json(kind: &str, challenge: &str, origin: &str) -> Result<Vec<u8>, WebAuthnError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct ClientData<'a> {
        r#type: &'a str,
        challenge: &'a str,
        origin: &'a str,
        cross_origin: bool,
    }
    serde_json::to_vec(&ClientData {
        r#type: kind,
        challenge,
        origin,
        cross_origin: false,
    })
    .map_err(|_| WebAuthnError::Serialization)
}

fn append_cose_public_key(output: &mut Vec<u8>, point: &[u8]) -> Result<(), WebAuthnError> {
    if point.len() != 65 || point[0] != 4 {
        return Err(WebAuthnError::InvalidInput);
    }
    output.extend_from_slice(&[0xa5, 1, 2, 3, 0x26, 0x20, 1]);
    output.extend_from_slice(&[0x21, 0x58, 32]);
    output.extend_from_slice(&point[1..33]);
    output.extend_from_slice(&[0x22, 0x58, 32]);
    output.extend_from_slice(&point[33..]);
    Ok(())
}

fn encode_spki(public_point: &[u8]) -> Result<Vec<u8>, WebAuthnError> {
    if public_point.len() != 65 || public_point[0] != 4 {
        return Err(WebAuthnError::InvalidInput);
    }
    let mut output = Vec::with_capacity(SPKI_PREFIX.len() + public_point.len());
    output.extend_from_slice(SPKI_PREFIX);
    output.extend_from_slice(public_point);
    Ok(output)
}

fn attestation_object(auth_data: &[u8]) -> Result<Vec<u8>, WebAuthnError> {
    let mut output = Vec::with_capacity(auth_data.len() + 48);
    output.extend_from_slice(&[0xa3, 0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e']);
    output.extend_from_slice(&[0x67, b'a', b't', b't', b'S', b't', b'm', b't', 0xa0]);
    output.extend_from_slice(&[0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a']);
    append_cbor_bytes(&mut output, auth_data)?;
    Ok(output)
}

fn append_cbor_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), WebAuthnError> {
    match bytes.len() {
        0..=23 => output.push(0x40 | bytes.len() as u8),
        24..=255 => {
            output.push(0x58);
            output.push(bytes.len() as u8);
        }
        256..=65535 => {
            output.push(0x59);
            output.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        }
        _ => return Err(WebAuthnError::Serialization),
    }
    output.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn assembles_registration_and_assertion_data() {
        let request = serde_json::json!({
            "rpId": "login.example",
            "origin": "https://login.example",
            "challenge": URL_SAFE_NO_PAD.encode([7u8; 32]),
            "userHandle": URL_SAFE_NO_PAD.encode([8u8; 16]),
            "username": "alice@example.com"
        });
        let created =
            create_webauthn_credential_json(&serde_json::to_vec(&request).unwrap()).unwrap();
        let registration: Value = serde_json::from_slice(&created).unwrap();
        let auth_data = URL_SAFE_NO_PAD
            .decode(
                registration["response"]["authenticatorData"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(auth_data[32], 0x5d);
        assert_eq!(&auth_data[..32], &sha256(b"login.example"));
        assert_eq!(registration["response"]["publicKeyAlgorithm"], -7);
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(registration["response"]["publicKeySpki"].as_str().unwrap())
                .unwrap()
                .len(),
            91
        );

        let signing = serde_json::json!({
            "rpId": "login.example",
            "origin": "https://login.example",
            "challenge": URL_SAFE_NO_PAD.encode([9u8; 32]),
            "credentialId": registration["credentialId"],
            "userHandle": registration["userHandle"],
            "privateKeyPkcs8": registration["privateKeyPkcs8"]
        });
        let asserted =
            create_webauthn_assertion_json(&serde_json::to_vec(&signing).unwrap()).unwrap();
        let assertion: Value = serde_json::from_slice(&asserted).unwrap();
        let sign_auth_data = URL_SAFE_NO_PAD
            .decode(assertion["authenticatorData"].as_str().unwrap())
            .unwrap();
        assert_eq!(sign_auth_data[32], 0x1d);
        assert!(!assertion["signature"].as_str().unwrap().is_empty());
    }

    #[test]
    fn rejects_noncanonical_challenges_and_bad_private_keys() {
        let request = serde_json::json!({
            "rpId": "login.example",
            "origin": "https://login.example",
            "challenge": "not-base64!",
            "userHandle": URL_SAFE_NO_PAD.encode([8u8; 16]),
            "username": "alice@example.com"
        });
        assert_eq!(
            create_webauthn_credential_json(&serde_json::to_vec(&request).unwrap()),
            Err(WebAuthnError::InvalidInput)
        );

        let signing = serde_json::json!({
            "rpId": "login.example",
            "origin": "https://login.example",
            "challenge": URL_SAFE_NO_PAD.encode([9u8; 32]),
            "credentialId": URL_SAFE_NO_PAD.encode([1u8; 32]),
            "userHandle": URL_SAFE_NO_PAD.encode([8u8; 16]),
            "privateKeyPkcs8": URL_SAFE_NO_PAD.encode([0u8; 32])
        });
        assert_eq!(
            create_webauthn_assertion_json(&serde_json::to_vec(&signing).unwrap()),
            Err(WebAuthnError::Crypto)
        );
    }
}
