use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Debug, PartialEq, Eq)]
pub enum HeaderError {
    Invalid,
    UnsupportedVersion(u16, u16),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Header<'a> {
    major: u16,
    minor: u16,
    end: usize,
    fields: HashMap<u8, (usize, usize)>,
    kdf: Option<HashMap<&'a str, Value>>,
}

impl Header<'_> {
    pub fn major(&self) -> u16 {
        self.major
    }

    pub fn minor(&self) -> u16 {
        self.minor
    }

    pub fn end(&self) -> usize {
        self.end
    }

    pub fn field(&self, id: u8) -> Option<(usize, usize)> {
        self.fields.get(&id).copied()
    }

    pub fn kdf_value(&self, name: &str) -> Option<&Value> {
        self.kdf.as_ref()?.get(name)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], HeaderError> {
        let end = self.offset.checked_add(len).ok_or(HeaderError::Invalid)?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or(HeaderError::Invalid)?;
        self.offset = end;
        Ok(value)
    }

    fn u16(&mut self) -> Result<u16, HeaderError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, HeaderError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
}

pub fn parse(input: &[u8]) -> Result<Header<'_>, HeaderError> {
    let input = &input[..input.len().min(4 * 1024 * 1024)];
    let mut reader = Reader {
        bytes: input,
        offset: 0,
    };
    if reader.u32()? != 0x9aa2d903 || reader.u32()? != 0xb54bfb67 {
        return Err(HeaderError::Invalid);
    }
    let minor = reader.u16()?;
    let major = reader.u16()?;
    if !matches!(major, 3 | 4) {
        return Err(HeaderError::UnsupportedVersion(major, minor));
    }
    let mut fields = HashMap::new();
    let mut kdf = None;
    loop {
        let id = reader.take(1)?[0];
        let len = if major == 3 {
            usize::from(reader.u16()?)
        } else {
            reader.u32()? as usize
        };
        let start = reader.offset;
        let value = reader.take(len)?;
        match id {
            0 => break,
            2..=10 => {
                let minimum = match id {
                    3 | 10 => 4,
                    6 => 8,
                    _ => 0,
                };
                if len < minimum {
                    return Err(HeaderError::Invalid);
                }
                fields.insert(id, (start, len));
            }
            11 => kdf = Some(parse_kdf(value, start)?),
            _ => {}
        }
    }
    Ok(Header {
        major,
        minor,
        end: reader.offset,
        fields,
        kdf,
    })
}

pub fn parse_json(input: &[u8]) -> Result<Vec<u8>, HeaderError> {
    serde_json::to_vec(&parse(input)?).map_err(|_| HeaderError::Invalid)
}

fn parse_kdf(bytes: &[u8], file_offset: usize) -> Result<HashMap<&str, Value>, HeaderError> {
    let mut reader = Reader { bytes, offset: 0 };
    if reader.u16()? & 0xff00 != 0x0100 {
        return Err(HeaderError::Invalid);
    }
    let mut values = HashMap::new();
    while reader.offset < bytes.len() {
        let kind = reader.take(1)?[0];
        if kind == 0 {
            break;
        }
        let name_len = reader.u32()? as usize;
        let name = std::str::from_utf8(reader.take(name_len)?).map_err(|_| HeaderError::Invalid)?;
        let length = reader.u32()? as usize;
        let start = file_offset + reader.offset;
        let value = reader.take(length)?;
        let mut raw = Reader {
            bytes: value,
            offset: 0,
        };
        let decoded = match (name, kind) {
            ("$UUID" | "S", 0x42) => json!([start, length]),
            ("R" | "M" | "I" | "P", 0x04) => json!(raw.u32()?),
            ("R" | "M" | "I" | "P", 0x05) => {
                json!(i64::from_le_bytes(raw.take(8)?.try_into().unwrap()))
            }
            ("R" | "M" | "I" | "P", 0x0c) => {
                json!(i32::from_le_bytes(raw.take(4)?.try_into().unwrap()))
            }
            ("R" | "M" | "I" | "P", 0x0d) => {
                json!(i64::from_le_bytes(raw.take(8)?.try_into().unwrap()))
            }
            ("$UUID" | "S" | "R" | "M" | "I" | "P", _) => return Err(HeaderError::Invalid),
            _ => continue,
        };
        values.insert(name, decoded);
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_header_ranges_and_rejects_truncation() {
        let mut raw = vec![3, 217, 162, 154, 103, 251, 75, 181, 1, 0, 3, 0];
        raw.extend([4, 2, 0, 10, 20, 0, 0, 0]);
        let parsed = parse(&raw).unwrap();
        assert_eq!((parsed.major, parsed.minor, parsed.end), (3, 1, raw.len()));
        assert_eq!(parsed.fields[&4], (15, 2));
        for len in 0..raw.len() {
            assert!(parse(&raw[..len]).is_err());
        }
        raw[13] = 255;
        assert!(parse(&raw).is_err());
    }
}
