const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[derive(Debug, PartialEq, Eq)]
pub enum RecoveryKeyError {
    InvalidCharacter,
    InvalidLength,
}

/// Formats a 256-bit recovery key as unpadded RFC 4648 Base32 in groups of four.
pub fn format(raw: &[u8]) -> Result<String, RecoveryKeyError> {
    if raw.len() != 32 {
        return Err(RecoveryKeyError::InvalidLength);
    }
    let mut encoded = String::with_capacity(64);
    let mut buffer: u32 = 0;
    let mut bits_left = 0u8;
    for byte in raw {
        buffer = ((buffer << 8) | u32::from(*byte)) & 0xffff;
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            encoded.push(BASE32_ALPHABET[((buffer >> bits_left) & 0x1f) as usize] as char);
            if encoded.len() % 5 == 4 {
                encoded.push('-');
            }
        }
    }
    if bits_left > 0 {
        encoded.push(BASE32_ALPHABET[((buffer << (5 - bits_left)) & 0x1f) as usize] as char);
    }
    if encoded.ends_with('-') {
        encoded.pop();
    }
    Ok(encoded)
}

/// Parses an unpadded recovery key, ignoring spaces and dashes.
pub fn parse(formatted: &str) -> Result<[u8; 32], RecoveryKeyError> {
    let mut output = Vec::with_capacity(32);
    let mut buffer: u32 = 0;
    let mut bits_left = 0u8;
    for character in formatted
        .chars()
        .filter(|character| !character.is_whitespace() && *character != '-')
        .map(|character| character.to_ascii_uppercase())
    {
        let value = BASE32_ALPHABET
            .iter()
            .position(|candidate| *candidate as char == character)
            .ok_or(RecoveryKeyError::InvalidCharacter)? as u32;
        buffer = ((buffer << 5) | value) & 0xffff;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            output.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }
    output
        .try_into()
        .map_err(|_| RecoveryKeyError::InvalidLength)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_and_parses_a_256_bit_key() {
        let raw: Vec<u8> = (0..32).collect();
        let formatted = format(&raw).unwrap();
        assert_eq!(formatted.len(), 64);
        assert_eq!(parse(&formatted).unwrap().to_vec(), raw);
        assert_eq!(
            parse(&formatted.to_ascii_lowercase().replace('-', " ")).unwrap(),
            <Vec<u8> as TryInto<[u8; 32]>>::try_into(raw).unwrap()
        );
    }

    #[test]
    fn rejects_invalid_recovery_keys() {
        assert_eq!(format(&[0; 31]), Err(RecoveryKeyError::InvalidLength));
        assert_eq!(
            parse("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"),
            Err(RecoveryKeyError::InvalidCharacter)
        );
        assert_eq!(parse("AAAA"), Err(RecoveryKeyError::InvalidLength));
    }
}
