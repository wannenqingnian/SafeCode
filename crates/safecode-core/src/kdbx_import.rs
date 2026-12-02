use crate::crypto::{argon2id_into, hmac_sha256, sha256, sha512};
use crate::kdbx_crypto::{aes_kdf, chacha_at, decrypt_aes};
use crate::kdbx_header::{self, HeaderError};
use crate::kdbx_stream::{self, StreamError};
use crate::kdbx_xml;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const MAX_FILE_BYTES: usize = 256 * 1024 * 1024;
const MAX_ARGON_MEMORY_KIB: u32 = 512 * 1024;
const AES_256_CBC: [u8; 16] = [
    0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff,
];
const CHACHA20: [u8; 16] = [
    0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a,
];
const KDF_AES: [u8; 16] = [
    0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea,
];
const KDF_ARGON2ID: [u8; 16] = [
    0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6,
];
const KDF_ARGON2D: [u8; 16] = [
    0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportError {
    Invalid,
    Unsupported,
    Authentication,
    Integrity,
    Limit,
}

/// Imports a complete KeePass database. The credential buffer is:
/// `u32 little-endian password length || UTF-8 password || keyfile bytes`.
/// The returned JSON has the same normalized schema as `parse_kdbx_v1`.
pub fn import_database(file: &[u8], credentials: &[u8]) -> Result<Vec<u8>, ImportError> {
    if file.len() < 32 || file.len() > MAX_FILE_BYTES || credentials.len() < 4 {
        return Err(if file.len() > MAX_FILE_BYTES {
            ImportError::Limit
        } else {
            ImportError::Invalid
        });
    }
    let password_len = u32::from_le_bytes(credentials[..4].try_into().unwrap()) as usize;
    let password_end = 4usize
        .checked_add(password_len)
        .filter(|end| *end <= credentials.len())
        .ok_or(ImportError::Invalid)?;
    let password = &credentials[4..password_end];
    let key_file = &credentials[password_end..];
    if password.is_empty() && key_file.is_empty() {
        return Err(ImportError::Invalid);
    }

    let header = kdbx_header::parse(file).map_err(map_header_error)?;
    let outer_header = &file[..header.end()];
    let cipher = field(file, &header, 2).unwrap_or(&AES_256_CBC);
    let compression = field(file, &header, 3)
        .map(|value| read_u32(value))
        .transpose()?
        .unwrap_or(0);
    let master_seed = field(file, &header, 4).ok_or(ImportError::Invalid)?;
    let encryption_iv = field(file, &header, 7).ok_or(ImportError::Invalid)?;
    if master_seed.len() != 32 || !matches!(compression, 0 | 1) {
        return Err(ImportError::Invalid);
    }

    let composite = derive_composite_key(password, key_file)?;
    let transformed = if header.major() == 3 {
        let seed = field(file, &header, 5).ok_or(ImportError::Invalid)?;
        let rounds = field(file, &header, 6)
            .map(read_u64)
            .transpose()?
            .ok_or(ImportError::Invalid)?;
        if seed.len() != 32 || rounds == 0 {
            return Err(ImportError::Invalid);
        }
        aes_kdf(&*composite, seed, rounds)
            .map(|value| Zeroizing::new(value.to_vec()))
            .map_err(map_crypto)?
    } else {
        derive_kdbx4_kdf(&*composite, file, &header)?
    };

    let mut master_material = Zeroizing::new(Vec::with_capacity(64));
    master_material.extend_from_slice(master_seed);
    master_material.extend_from_slice(&transformed);
    let master_key = Zeroizing::new(sha256(&master_material));
    master_material.zeroize();

    let (inner, params) = if header.major() == 3 {
        let start = field(file, &header, 9).ok_or(ImportError::Invalid)?;
        let decrypted = decrypt_outer(
            file[header.end()..].to_vec(),
            cipher,
            &*master_key,
            encryption_iv,
        )?;
        if decrypted.len() < start.len() || !constant_time_equal(&decrypted[..start.len()], start) {
            return Err(ImportError::Authentication);
        }
        let block_data = Zeroizing::new(decrypted[start.len()..].to_vec());
        let stream =
            Zeroizing::new(kdbx_stream::read_hashed_blocks(&block_data).map_err(map_stream)?);
        let decoded = decode_payload(&stream, compression)?;
        let stream_id = field(file, &header, 10)
            .map(read_u32)
            .transpose()?
            .unwrap_or(0);
        let stream_key = field(file, &header, 8);
        let params = serde_json::json!({
            "majorVersion": 3,
            "minorVersion": header.minor(),
            "streamId": stream_id,
            "protectedStreamKey": stream_key.map(|value| STANDARD.encode(value)),
        });
        (decoded, params)
    } else {
        let authenticated = file.get(header.end()..).ok_or(ImportError::Invalid)?;
        if authenticated.len() < 64 {
            return Err(ImportError::Invalid);
        }
        let expected_sha = &authenticated[..32];
        let expected_hmac = &authenticated[32..64];
        if !constant_time_equal(&sha256(outer_header), expected_sha) {
            return Err(ImportError::Authentication);
        }
        let mut hmac_base_input = Zeroizing::new(Vec::with_capacity(97));
        hmac_base_input.extend_from_slice(master_seed);
        hmac_base_input.extend_from_slice(&transformed);
        hmac_base_input.push(1);
        let hmac_base = Zeroizing::new(sha512(&hmac_base_input));
        let header_hmac_key = hmac_block_key(&*hmac_base, -1);
        if !constant_time_equal(&hmac_sha256(&*header_hmac_key, outer_header), expected_hmac) {
            return Err(ImportError::Authentication);
        }
        let encrypted = Zeroizing::new(
            kdbx_stream::read_hmac_blocks(&authenticated[64..], &*hmac_base).map_err(map_stream)?,
        );
        let decrypted = decrypt_outer(encrypted.to_vec(), cipher, &*master_key, encryption_iv)?;
        let decoded = decode_payload(&decrypted, compression)?;
        (
            decoded,
            serde_json::json!({
                "majorVersion": 4,
                "minorVersion": header.minor(),
            }),
        )
    };

    kdbx_xml::parse_database_json(
        &inner,
        &serde_json::to_vec(&params).map_err(|_| ImportError::Invalid)?,
    )
    .map_err(|_| ImportError::Invalid)
}

fn field<'a>(file: &'a [u8], header: &kdbx_header::Header<'_>, id: u8) -> Option<&'a [u8]> {
    let (start, len) = header.field(id)?;
    file.get(start..start.checked_add(len)?)
}

fn derive_composite_key(
    password: &[u8],
    key_file: &[u8],
) -> Result<Zeroizing<[u8; 32]>, ImportError> {
    let mut parts = Zeroizing::new(Vec::new());
    if !password.is_empty() {
        parts.extend_from_slice(&sha256(password));
    }
    if !key_file.is_empty() {
        parts.extend_from_slice(&parse_key_file(key_file)?);
    }
    let composite = Zeroizing::new(sha256(&parts));
    parts.zeroize();
    Ok(composite)
}

fn parse_key_file(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let text = std::str::from_utf8(bytes).unwrap_or("").trim();
    if text.starts_with("<?xml") || text.contains("<KeyFile>") {
        if text.contains("<!DOCTYPE") || text.contains("<!ENTITY") {
            return Err(ImportError::Invalid);
        }
        let start = text.find("<Data>").ok_or(ImportError::Invalid)? + 6;
        let end = text[start..]
            .find("</Data>")
            .map(|offset| start + offset)
            .ok_or(ImportError::Invalid)?;
        let encoded: String = text[start..end]
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        if encoded.len() == 64 && encoded.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return decode_hex(&encoded);
        }
        return STANDARD
            .decode(encoded)
            .map(Zeroizing::new)
            .map_err(|_| ImportError::Invalid);
    }
    if bytes.len() == 64 && bytes.iter().all(u8::is_ascii_hexdigit) {
        let text = std::str::from_utf8(bytes).map_err(|_| ImportError::Invalid)?;
        return decode_hex(text);
    }
    if bytes.len() == 32 {
        return Ok(Zeroizing::new(bytes.to_vec()));
    }
    Ok(Zeroizing::new(sha256(bytes).to_vec()))
}

fn decode_hex(value: &str) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    if value.len() % 2 != 0 {
        return Err(ImportError::Invalid);
    }
    let mut output = Zeroizing::new(Vec::with_capacity(value.len() / 2));
    for pair in value.as_bytes().chunks_exact(2) {
        let high = hex_nibble(pair[0]).ok_or(ImportError::Invalid)?;
        let low = hex_nibble(pair[1]).ok_or(ImportError::Invalid)?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn derive_kdbx4_kdf(
    composite: &[u8],
    file: &[u8],
    header: &kdbx_header::Header<'_>,
) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let uuid = kdf_bytes(file, header, "$UUID").ok_or(ImportError::Invalid)?;
    if uuid == KDF_AES {
        let seed = kdf_bytes(file, header, "S").ok_or(ImportError::Invalid)?;
        let rounds = kdf_u64(header, "R").ok_or(ImportError::Invalid)?;
        if seed.len() != 32 || rounds == 0 {
            return Err(ImportError::Invalid);
        }
        return aes_kdf(composite, seed, rounds)
            .map(|value| Zeroizing::new(value.to_vec()))
            .map_err(map_crypto);
    }
    if uuid == KDF_ARGON2ID {
        let salt = kdf_bytes(file, header, "S").ok_or(ImportError::Invalid)?;
        let memory_bytes = kdf_u64(header, "M").ok_or(ImportError::Invalid)?;
        let iterations = kdf_u64(header, "I").ok_or(ImportError::Invalid)?;
        let parallelism = kdf_u64(header, "P").ok_or(ImportError::Invalid)?;
        if salt.len() < 8 || memory_bytes < 1024 || iterations == 0 {
            return Err(ImportError::Invalid);
        }
        let memory_kib = memory_bytes / 1024;
        if memory_kib > u64::from(MAX_ARGON_MEMORY_KIB) || iterations > 100 {
            return Err(ImportError::Limit);
        }
        let parallelism = u32::try_from(parallelism).map_err(|_| ImportError::Invalid)?;
        if parallelism == 0 || u64::from(parallelism) > memory_kib / 8 {
            return Err(ImportError::Invalid);
        }
        let mut output = Zeroizing::new(vec![0u8; 32]);
        argon2id_into(
            composite,
            salt,
            memory_kib as u32,
            iterations as u32,
            parallelism,
            &mut output,
        )
        .map_err(|_| ImportError::Invalid)?;
        return Ok(output);
    }
    if uuid == KDF_ARGON2D {
        return Err(ImportError::Unsupported);
    }
    Err(ImportError::Unsupported)
}

fn kdf_bytes<'a>(file: &'a [u8], header: &kdbx_header::Header<'_>, name: &str) -> Option<&'a [u8]> {
    let range = header.kdf_value(name)?.as_array()?;
    let start = range.first()?.as_u64()? as usize;
    let len = range.get(1)?.as_u64()? as usize;
    file.get(start..start.checked_add(len)?)
}

fn kdf_u64(header: &kdbx_header::Header<'_>, name: &str) -> Option<u64> {
    header.kdf_value(name)?.as_u64()
}

fn decrypt_outer(
    ciphertext: Vec<u8>,
    cipher: &[u8],
    key: &[u8],
    iv: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let plain = match cipher {
        value if value == AES_256_CBC => decrypt_aes(&ciphertext, key, iv),
        value if value == CHACHA20 => {
            if iv.len() != 12 {
                return Err(ImportError::Invalid);
            }
            chacha_at(&ciphertext, key, iv, 0)
        }
        _ => return Err(ImportError::Unsupported),
    }
    .map_err(map_crypto)?;
    Ok(Zeroizing::new(plain))
}

fn decode_payload(payload: &[u8], compression: u32) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    match compression {
        0 => Ok(Zeroizing::new(payload.to_vec())),
        1 => kdbx_stream::decompress_gzip(payload)
            .map(Zeroizing::new)
            .map_err(map_stream),
        _ => Err(ImportError::Unsupported),
    }
}

fn hmac_block_key(base: &[u8], index: i64) -> Zeroizing<[u8; 64]> {
    let index_bytes = if index < 0 {
        [0xff; 8]
    } else {
        (index as u64).to_le_bytes()
    };
    let mut input = Zeroizing::new(Vec::with_capacity(72));
    input.extend_from_slice(&index_bytes);
    input.extend_from_slice(base);
    Zeroizing::new(sha512(&input))
}

fn read_u32(bytes: &[u8]) -> Result<u32, ImportError> {
    bytes
        .get(..4)
        .and_then(|value| value.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(ImportError::Invalid)
}

fn read_u64(bytes: &[u8]) -> Result<u64, ImportError> {
    bytes
        .get(..8)
        .and_then(|value| value.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or(ImportError::Invalid)
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && bool::from(left.ct_eq(right))
}

fn map_header_error(error: HeaderError) -> ImportError {
    match error {
        HeaderError::Invalid => ImportError::Invalid,
        HeaderError::UnsupportedVersion(_, _) => ImportError::Unsupported,
    }
}

fn map_stream(error: StreamError) -> ImportError {
    match error {
        StreamError::AuthenticationFailed => ImportError::Integrity,
        StreamError::Limit => ImportError::Limit,
        StreamError::Invalid => ImportError::Invalid,
    }
}

fn map_crypto(error: crate::crypto::CryptoError) -> ImportError {
    match error {
        crate::crypto::CryptoError::AuthenticationFailed => ImportError::Authentication,
        crate::crypto::CryptoError::InvalidInput => ImportError::Invalid,
    }
}
