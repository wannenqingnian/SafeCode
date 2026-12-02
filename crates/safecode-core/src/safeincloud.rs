use aes::Aes256;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use flate2::bufread::ZlibDecoder;
use pbkdf2::pbkdf2_hmac;
use serde::Serialize;
use sha1::Sha1;
use std::io::Read;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MAX_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;
const MAGIC: u16 = 1285;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DetectedHeader {
    format: &'static str,
    magic: Option<u16>,
    schema_version: Option<u8>,
    is_verified_version: bool,
    description: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportError {
    InvalidFormat,
    UnsupportedVersion,
    Corrupt,
    InvalidPassword,
    OutputLimit,
}

pub fn detect_header_json(bytes: &[u8], file_name: &str) -> Result<Vec<u8>, ImportError> {
    if bytes.len() > 512 * 1024 * 1024 {
        return Err(ImportError::OutputLimit);
    }
    let header = if bytes.len() >= 3 && u16::from_le_bytes([bytes[0], bytes[1]]) == MAGIC {
        let version = bytes[2];
        let verified = version == 1;
        DetectedHeader {
            format: "nativeDb",
            magic: Some(MAGIC),
            schema_version: Some(version),
            is_verified_version: verified,
            description: if verified {
                format!("SafeInCloud 原生加密数据库 (Magic: {MAGIC}, 版本 v{version} · 已验证兼容)")
            } else {
                format!("SafeInCloud 原生加密数据库 (Magic: {MAGIC}, 版本 v{version} · 暂未验证)")
            },
        }
    } else {
        let prefix = std::str::from_utf8(&bytes[..bytes.len().min(512)])
            .unwrap_or("")
            .trim_start_matches('\u{feff}')
            .trim_start();
        if prefix.starts_with("<?xml") || prefix.starts_with("<database") {
            DetectedHeader {
                format: "xml",
                magic: None,
                schema_version: None,
                is_verified_version: true,
                description: "SafeInCloud XML 导出文件".to_owned(),
            }
        } else if file_name.to_ascii_lowercase().ends_with(".csv")
            || (prefix.contains(',') && prefix.contains('\n'))
        {
            DetectedHeader {
                format: "csv",
                magic: None,
                schema_version: None,
                is_verified_version: true,
                description: "SafeInCloud CSV 导出文件".to_owned(),
            }
        } else {
            DetectedHeader {
                format: "unknown",
                magic: None,
                schema_version: None,
                is_verified_version: false,
                description: "无法识别的文件格式".to_owned(),
            }
        }
    };
    serde_json::to_vec(&header).map_err(|_| ImportError::Corrupt)
}

fn field<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], ImportError> {
    let (&len, rest) = input.split_first().ok_or(ImportError::Corrupt)?;
    let (value, tail) = rest
        .split_at_checked(len as usize)
        .ok_or(ImportError::Corrupt)?;
    *input = tail;
    Ok(value)
}

fn decrypt<'a>(buf: &'a mut [u8], key: &[u8], iv: &[u8]) -> Result<&'a [u8], ImportError> {
    cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
        .map_err(|_| ImportError::Corrupt)?
        .decrypt_padded_mut::<Pkcs7>(buf)
        .map_err(|_| ImportError::Corrupt)
}

pub fn decrypt_db(
    bytes: &[u8],
    password: &[u8],
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    if bytes.len() < 16 {
        return Err(ImportError::Corrupt);
    }
    if bytes[..2] != [5, 5] {
        return Err(ImportError::InvalidFormat);
    }
    if bytes[2] != 1 {
        return Err(ImportError::UnsupportedVersion);
    }
    let mut remaining = &bytes[3..];
    let salt = field(&mut remaining)?;
    let iv = field(&mut remaining)?;
    let salt2 = field(&mut remaining)?;
    let header = field(&mut remaining)?;
    if iv.len() != 16 || header.is_empty() || remaining.is_empty() {
        return Err(ImportError::Corrupt);
    }

    let mut outer_key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha1>(password, salt, 10_000, outer_key.as_mut());
    let mut outer_data = Zeroizing::new(header.to_vec());
    let mut metadata = decrypt(&mut outer_data, outer_key.as_ref(), iv)
        .map_err(|_| ImportError::InvalidPassword)?;
    let iv2 = field(&mut metadata)?;
    let key2 = field(&mut metadata)?;
    let check = field(&mut metadata)?;
    if iv2.len() != 16 || key2.len() != 32 || check.is_empty() {
        return Err(ImportError::InvalidPassword);
    }
    let mut computed = Zeroizing::new(vec![0; check.len()]);
    pbkdf2_hmac::<Sha1>(key2, salt2, 1_000, &mut computed);
    if !bool::from(computed.as_slice().ct_eq(check)) {
        return Err(ImportError::InvalidPassword);
    }

    let mut payload = Zeroizing::new(remaining.to_vec());
    let compressed = decrypt(&mut payload, key2, iv2)?;
    let limit = limit.min(MAX_DECOMPRESSED_BYTES);
    let mut xml = Zeroizing::new(Vec::new());
    ZlibDecoder::new(compressed)
        .take(limit as u64 + 1)
        .read_to_end(&mut xml)
        .map_err(|_| ImportError::Corrupt)?;
    if xml.len() > limit {
        return Err(ImportError::OutputLimit);
    }
    std::str::from_utf8(&xml).map_err(|_| ImportError::Corrupt)?;
    Ok(xml)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_native_xml_csv_and_unknown_files() {
        let native = detect_header_json(&[5, 5, 1, 0], "").unwrap();
        assert!(std::str::from_utf8(&native)
            .unwrap()
            .contains("\"nativeDb\""));
        let unsupported = detect_header_json(&[5, 5, 2, 0], "").unwrap();
        assert!(std::str::from_utf8(&unsupported)
            .unwrap()
            .contains("\"isVerifiedVersion\":false"));
        let xml = detect_header_json(b"\xef\xbb\xbf<?xml version=\"1.0\"?>", "").unwrap();
        assert!(std::str::from_utf8(&xml).unwrap().contains("\"xml\""));
        let csv = detect_header_json(b"title,username\nExample,alice", "backup.csv").unwrap();
        assert!(std::str::from_utf8(&csv).unwrap().contains("\"csv\""));
        let unknown = detect_header_json(b"not a database", "").unwrap();
        assert!(std::str::from_utf8(&unknown)
            .unwrap()
            .contains("\"unknown\""));
    }
}
