use hmac::{Hmac, Mac};
use serde::Serialize;
use sha1::Sha1;
use sha2::{Sha256, Sha512};

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[derive(Debug)]
pub enum TotpError {
    InvalidBase32,
    InvalidConfig,
    InvalidParameters,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpConfig {
    pub secret_base32: String,
    pub issuer: Option<String>,
    pub account_name: Option<String>,
    pub digits: u8,
    pub period: u64,
    pub algorithm: String,
}

fn decode_component(input: &str, plus_as_space: bool) -> Result<String, TotpError> {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(TotpError::InvalidConfig);
                }
                let high = (bytes[index + 1] as char)
                    .to_digit(16)
                    .ok_or(TotpError::InvalidConfig)?;
                let low = (bytes[index + 2] as char)
                    .to_digit(16)
                    .ok_or(TotpError::InvalidConfig)?;
                decoded.push(((high << 4) | low) as u8);
                index += 3;
            }
            b'+' if plus_as_space => {
                decoded.push(b' ');
                index += 1;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded).map_err(|_| TotpError::InvalidConfig)
}

fn query_parameters(query: &str) -> Result<Vec<(String, String)>, TotpError> {
    let mut values = Vec::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        values.push((decode_component(key, true)?, decode_component(value, true)?));
    }
    Ok(values)
}

fn query_value<'a>(parameters: &'a [(String, String)], key: &str) -> Option<&'a str> {
    parameters
        .iter()
        .rev()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

/// Parses a standard otpauth URI or a plain Base32 secret.
pub fn parse_uri(input: &str) -> Result<TotpConfig, TotpError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(TotpError::InvalidConfig);
    }

    if trimmed
        .get(.."otpauth://".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth://"))
    {
        let remainder = &trimmed["otpauth://".len()..];
        let without_fragment = remainder.split('#').next().unwrap_or_default();
        let (location, query) = without_fragment
            .split_once('?')
            .unwrap_or((without_fragment, ""));
        let (host, raw_label) = location.split_once('/').unwrap_or((location, ""));
        if !host.eq_ignore_ascii_case("totp") {
            return Err(TotpError::InvalidConfig);
        }

        let parameters = query_parameters(query)?;
        let secret = query_value(&parameters, "secret")
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or(TotpError::InvalidConfig)?;
        let label = decode_component(raw_label, false)?;
        let mut issuer = query_value(&parameters, "issuer").map(str::to_owned);
        let mut account_name = Some(label.clone());
        if let Some((label_issuer, label_account)) = label.split_once(':') {
            if issuer.is_none() {
                issuer = Some(label_issuer.trim().to_owned());
            }
            account_name = Some(label_account.trim().to_owned());
        }

        let digits = query_value(&parameters, "digits")
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(6)
            .clamp(6, 8) as u8;
        let period = query_value(&parameters, "period")
            .and_then(|value| value.parse::<i64>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(30) as u64;
        let algorithm = match query_value(&parameters, "algorithm")
            .unwrap_or("SHA1")
            .to_ascii_uppercase()
            .as_str()
        {
            "SHA256" => "SHA256",
            "SHA512" => "SHA512",
            _ => "SHA1",
        };

        return Ok(TotpConfig {
            secret_base32: secret.to_owned(),
            issuer,
            account_name,
            digits,
            period,
            algorithm: algorithm.to_owned(),
        });
    }

    let normalized: String = trimmed
        .chars()
        .filter(|character| !character.is_whitespace() && !matches!(character, '-' | '='))
        .map(|character| character.to_ascii_uppercase())
        .collect();
    if normalized.len() < 8
        || !normalized
            .bytes()
            .all(|byte| BASE32_ALPHABET.contains(&byte))
    {
        return Err(TotpError::InvalidConfig);
    }
    Ok(TotpConfig {
        secret_base32: normalized,
        issuer: None,
        account_name: None,
        digits: 6,
        period: 30,
        algorithm: "SHA1".to_owned(),
    })
}

pub fn parse_uri_json(input: &str) -> Result<String, TotpError> {
    serde_json::to_string(&parse_uri(input)?).map_err(|_| TotpError::InvalidConfig)
}

/// Decodes an RFC 4648 Base32 secret, ignoring padding, spaces and dashes.
pub fn decode_base32(input: &str) -> Result<Vec<u8>, TotpError> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    for character in input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
    {
        let value = BASE32_ALPHABET
            .iter()
            .position(|c| *c as char == character)
            .ok_or(TotpError::InvalidBase32)? as u32;
        buffer = (buffer << 5) | value;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }
    Ok(out)
}

fn hmac_bytes(algorithm: u8, key: &[u8], message: &[u8]) -> Vec<u8> {
    match algorithm {
        2 => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
                .expect("HMAC accepts keys of any length");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
        3 => {
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key)
                .expect("HMAC accepts keys of any length");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
        _ => {
            let mut mac =
                <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC accepts keys of any length");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

/// Generates an RFC 6238 TOTP code for the given counter.
/// Algorithm identifiers are 1 for SHA-1, 2 for SHA-256 and 3 for SHA-512.
pub fn generate_code(
    algorithm: u8,
    secret: &[u8],
    counter: u64,
    digits: u8,
) -> Result<String, TotpError> {
    if !(6..=8).contains(&digits) {
        return Err(TotpError::InvalidParameters);
    }
    let counter_bytes = counter.to_be_bytes();
    let hash = hmac_bytes(algorithm, secret, &counter_bytes);
    let offset = (hash[hash.len() - 1] & 0x0F) as usize;
    let binary = ((hash[offset] as u32 & 0x7F) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    let modulus = 10u32.pow(digits as u32);
    Ok(format!(
        "{:0width$}",
        binary % modulus,
        width = digits as usize
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex::decode;

    /// Builds the repeating decimal seed used by the RFC 6238 test vectors.
    fn rfc_seed(length: usize) -> Vec<u8> {
        let pattern = b"1234567890";
        pattern.iter().cycle().take(length).copied().collect()
    }

    #[test]
    fn matches_rfc6238_test_vectors() {
        let secret = rfc_seed(20);
        let vectors = [
            (1u64, "94287082"),
            (37037036, "07081804"),
            (37037037, "14050471"),
            (41152263, "89005924"),
            (66666666, "69279037"),
            (666666666, "65353130"),
        ];
        for (counter, expected) in vectors {
            assert_eq!(
                generate_code(1, &secret, counter, 8).unwrap(),
                expected,
                "counter {counter}"
            );
        }
    }

    #[test]
    fn matches_rfc6238_sha256_and_sha512_vectors() {
        let sha256_secret = rfc_seed(32);
        let sha512_secret = rfc_seed(64);
        assert_eq!(generate_code(2, &sha256_secret, 1, 8).unwrap(), "46119246");
        assert_eq!(generate_code(3, &sha512_secret, 1, 8).unwrap(), "90693936");
    }

    #[test]
    fn decodes_base32_ignoring_padding_and_spacing() {
        assert_eq!(
            decode_base32("jbsw y3dp ehpk 3pxp").unwrap(),
            decode("48656c6c6f21deadbeef").unwrap()
        );
        assert!(decode_base32("not-base32!").is_err());
    }

    #[test]
    fn parses_encoded_otpauth_uri_and_preserves_parameters() {
        let parsed = parse_uri(
            "otpauth://totp/Example%3Aalice%40example.com?secret=jbswy3dpehpk3pxp&issuer=Other+Corp&digits=8&period=45&algorithm=sha256",
        )
        .unwrap();
        assert_eq!(parsed.secret_base32, "jbswy3dpehpk3pxp");
        assert_eq!(parsed.issuer.as_deref(), Some("Other Corp"));
        assert_eq!(parsed.account_name.as_deref(), Some("alice@example.com"));
        assert_eq!(parsed.digits, 8);
        assert_eq!(parsed.period, 45);
        assert_eq!(parsed.algorithm, "SHA256");
    }

    #[test]
    fn parses_label_issuer_and_clamps_invalid_uri_defaults() {
        let parsed = parse_uri(
            "OTPAUTH://TOTP/Example:alice:work?secret=JBSWY3DPEHPK3PXP&digits=42&period=0&algorithm=unknown",
        )
        .unwrap();
        assert_eq!(parsed.issuer.as_deref(), Some("Example"));
        assert_eq!(parsed.account_name.as_deref(), Some("alice:work"));
        assert_eq!(parsed.digits, 8);
        assert_eq!(parsed.period, 30);
        assert_eq!(parsed.algorithm, "SHA1");
    }

    #[test]
    fn normalizes_plain_base32_and_rejects_invalid_configs() {
        let parsed = parse_uri(" jbsw-y3dp ehpk=3pxp ").unwrap();
        assert_eq!(parsed.secret_base32, "JBSWY3DPEHPK3PXP");
        assert!(matches!(
            parse_uri("otpauth://hotp/test?secret=JBSWY3DPEHPK3PXP"),
            Err(TotpError::InvalidConfig)
        ));
        assert!(matches!(
            parse_uri("otpauth://totp/test?secret="),
            Err(TotpError::InvalidConfig)
        ));
        assert!(matches!(
            parse_uri("otpauth://totp/%ZZ?secret=JBSWY3DPEHPK3PXP"),
            Err(TotpError::InvalidConfig)
        ));
        assert!(matches!(
            parse_uri("NOT-BASE38"),
            Err(TotpError::InvalidConfig)
        ));
    }
}
