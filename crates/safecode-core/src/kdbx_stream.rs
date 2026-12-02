use crate::crypto;
use base64::Engine;
use flate2::read::GzDecoder;
use hmac::{Hmac, Mac};
use serde::Serialize;
use std::io::Read;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamError {
    Invalid,
    AuthenticationFailed,
    Limit,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryRange {
    pub index: usize,
    pub start: usize,
    pub len: usize,
    pub flags: u8,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InnerHeader {
    pub stream_id: u32,
    pub protected_stream_key: Option<String>,
    pub binaries: Vec<BinaryRange>,
    pub xml_start: usize,
    pub xml_len: usize,
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], StreamError> {
        let end = self.offset.checked_add(len).ok_or(StreamError::Invalid)?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or(StreamError::Invalid)?;
        self.offset = end;
        Ok(value)
    }

    fn u32(&mut self) -> Result<u32, StreamError> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| StreamError::Invalid)?,
        ))
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }
}

pub fn read_hashed_blocks(data: &[u8]) -> Result<Vec<u8>, StreamError> {
    read_hashed_blocks_with_limit(data, MAX_DECOMPRESSED_BYTES)
}

fn read_hashed_blocks_with_limit(data: &[u8], limit: usize) -> Result<Vec<u8>, StreamError> {
    let mut reader = Reader {
        bytes: data,
        offset: 0,
    };
    let mut output = Vec::new();
    let mut expected_index = 0u32;
    while reader.remaining() > 0 {
        let block_index = reader.u32()?;
        if block_index != expected_index {
            return Err(StreamError::Invalid);
        }
        expected_index = expected_index.checked_add(1).ok_or(StreamError::Invalid)?;
        let expected_hash = reader.take(32)?;
        let block_size = reader.u32()? as usize;
        if block_size == 0 {
            if expected_hash.iter().any(|byte| *byte != 0) || reader.remaining() != 0 {
                return Err(StreamError::Invalid);
            }
            return Ok(output);
        }
        let block = reader.take(block_size)?;
        let actual_hash = crypto::sha256(block);
        if !bool::from(actual_hash.as_slice().ct_eq(expected_hash)) {
            return Err(StreamError::AuthenticationFailed);
        }
        append_limited(&mut output, block, limit)?;
    }
    Err(StreamError::Invalid)
}

pub fn read_hmac_blocks(data: &[u8], hmac_key_base: &[u8]) -> Result<Vec<u8>, StreamError> {
    read_hmac_blocks_with_limit(data, hmac_key_base, MAX_DECOMPRESSED_BYTES)
}

fn read_hmac_blocks_with_limit(
    data: &[u8],
    hmac_key_base: &[u8],
    limit: usize,
) -> Result<Vec<u8>, StreamError> {
    if hmac_key_base.is_empty() {
        return Err(StreamError::Invalid);
    }
    let mut reader = Reader {
        bytes: data,
        offset: 0,
    };
    let mut output = Vec::new();
    let mut block_index = 0u64;
    while reader.remaining() > 0 {
        let expected_hmac = reader.take(32)?;
        let size_bytes = reader.take(4)?;
        let block_size = u32::from_le_bytes(size_bytes.try_into().unwrap()) as usize;
        let block = reader.take(block_size)?;
        verify_hmac_block(hmac_key_base, block_index, size_bytes, block, expected_hmac)?;
        if block_size == 0 {
            if reader.remaining() != 0 {
                return Err(StreamError::Invalid);
            }
            return Ok(output);
        }
        append_limited(&mut output, block, limit)?;
        block_index = block_index.checked_add(1).ok_or(StreamError::Invalid)?;
    }
    Err(StreamError::Invalid)
}

fn verify_hmac_block(
    hmac_key_base: &[u8],
    block_index: u64,
    size_bytes: &[u8],
    block: &[u8],
    expected_hmac: &[u8],
) -> Result<(), StreamError> {
    let index = block_index.to_le_bytes();
    let mut material = Zeroizing::new(Vec::with_capacity(index.len() + hmac_key_base.len()));
    material.extend_from_slice(&index);
    material.extend_from_slice(hmac_key_base);
    let block_key = Zeroizing::new(crypto::sha512(&material));
    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&*block_key)
        .map_err(|_| StreamError::Invalid)?;
    mac.update(&index);
    mac.update(size_bytes);
    mac.update(block);
    mac.verify_slice(expected_hmac)
        .map_err(|_| StreamError::AuthenticationFailed)
}

fn append_limited(output: &mut Vec<u8>, block: &[u8], limit: usize) -> Result<(), StreamError> {
    if output
        .len()
        .checked_add(block.len())
        .filter(|length| *length <= limit)
        .is_none()
    {
        return Err(StreamError::Limit);
    }
    output.extend_from_slice(block);
    Ok(())
}

pub fn decompress_gzip(data: &[u8]) -> Result<Vec<u8>, StreamError> {
    decompress_gzip_with_limit(data, MAX_DECOMPRESSED_BYTES)
}

fn decompress_gzip_with_limit(data: &[u8], limit: usize) -> Result<Vec<u8>, StreamError> {
    let decoder = GzDecoder::new(data);
    let mut output = Vec::new();
    decoder
        .take(limit as u64 + 1)
        .read_to_end(&mut output)
        .map_err(|_| StreamError::Invalid)?;
    if output.len() > limit {
        return Err(StreamError::Limit);
    }
    Ok(output)
}

pub fn parse_inner_header(data: &[u8]) -> Result<InnerHeader, StreamError> {
    if data.len() > MAX_DECOMPRESSED_BYTES {
        return Err(StreamError::Limit);
    }
    let mut reader = Reader {
        bytes: data,
        offset: 0,
    };
    let mut stream_id = 0u32;
    let mut stream_id_seen = false;
    let mut protected_stream_key = None;
    let mut binaries = Vec::new();
    loop {
        if reader.remaining() < 5 {
            return Err(StreamError::Invalid);
        }
        let id = reader.take(1)?[0];
        let len = reader.u32()? as usize;
        let start = reader.offset;
        let value = reader.take(len)?;
        match id {
            0 => {
                if len != 0 {
                    return Err(StreamError::Invalid);
                }
                break;
            }
            1 => {
                if stream_id_seen || len != 4 {
                    return Err(StreamError::Invalid);
                }
                stream_id = u32::from_le_bytes(value.try_into().unwrap());
                stream_id_seen = true;
            }
            2 => {
                if protected_stream_key.is_some() || value.is_empty() {
                    return Err(StreamError::Invalid);
                }
                protected_stream_key =
                    Some(base64::engine::general_purpose::STANDARD.encode(value));
            }
            3 => {
                let Some((&flags, binary)) = value.split_first() else {
                    return Err(StreamError::Invalid);
                };
                if flags & !1 != 0 {
                    return Err(StreamError::Invalid);
                }
                if binary.len() > MAX_ATTACHMENT_BYTES {
                    return Err(StreamError::Limit);
                }
                binaries.push(BinaryRange {
                    index: binaries.len(),
                    start: start + 1,
                    len: binary.len(),
                    flags,
                });
            }
            _ => {}
        }
    }
    let xml = reader.take(reader.remaining())?;
    if xml.is_empty() || std::str::from_utf8(xml).is_err() {
        return Err(StreamError::Invalid);
    }
    match (stream_id, protected_stream_key.as_ref()) {
        (0, None) => {}
        (2 | 3, Some(_)) => {}
        _ => return Err(StreamError::Invalid),
    }
    Ok(InnerHeader {
        stream_id,
        protected_stream_key,
        binaries,
        xml_start: reader.offset - xml.len(),
        xml_len: xml.len(),
    })
}

pub fn parse_inner_header_json(data: &[u8]) -> Result<Vec<u8>, StreamError> {
    serde_json::to_vec(&parse_inner_header(data)?).map_err(|_| StreamError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn hashed_stream(blocks: &[&[u8]]) -> Vec<u8> {
        let mut output = Vec::new();
        for (index, block) in blocks.iter().enumerate() {
            output.extend_from_slice(&(index as u32).to_le_bytes());
            output.extend_from_slice(&crypto::sha256(block));
            output.extend_from_slice(&(block.len() as u32).to_le_bytes());
            output.extend_from_slice(block);
        }
        output.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
        output.extend_from_slice(&[0; 32]);
        output.extend_from_slice(&0u32.to_le_bytes());
        output
    }

    fn hmac_block_key(base: &[u8], index: u64) -> [u8; 64] {
        let mut material = index.to_le_bytes().to_vec();
        material.extend_from_slice(base);
        crypto::sha512(&material)
    }

    fn hmac_block(base: &[u8], index: u64, block: &[u8]) -> Vec<u8> {
        let size = (block.len() as u32).to_le_bytes();
        let key = hmac_block_key(base, index);
        let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&key).unwrap();
        mac.update(&index.to_le_bytes());
        mac.update(&size);
        mac.update(block);
        let mut output = mac.finalize().into_bytes().to_vec();
        output.extend_from_slice(&size);
        output.extend_from_slice(block);
        output
    }

    fn hmac_stream(base: &[u8], blocks: &[&[u8]]) -> Vec<u8> {
        let mut output = Vec::new();
        for (index, block) in blocks.iter().enumerate() {
            output.extend_from_slice(&hmac_block(base, index as u64, block));
        }
        output.extend_from_slice(&hmac_block(base, blocks.len() as u64, &[]));
        output
    }

    fn inner_header(stream_key: &[u8], binary: &[u8], xml: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(&[1, 4, 0, 0, 0]);
        output.extend_from_slice(&3u32.to_le_bytes());
        output.extend_from_slice(&[2]);
        output.extend_from_slice(&(stream_key.len() as u32).to_le_bytes());
        output.extend_from_slice(stream_key);
        output.extend_from_slice(&[3]);
        output.extend_from_slice(&((binary.len() + 1) as u32).to_le_bytes());
        output.push(0);
        output.extend_from_slice(binary);
        output.extend_from_slice(&[0, 0, 0, 0, 0]);
        output.extend_from_slice(xml);
        output
    }

    #[test]
    fn hashed_blocks_require_integrity_terminal_and_no_residue() {
        let valid = hashed_stream(&[b"alpha", b"beta"]);
        assert_eq!(read_hashed_blocks(&valid).unwrap(), b"alphabeta");

        let mut tampered = valid.clone();
        tampered[12] ^= 1;
        assert_eq!(
            read_hashed_blocks(&tampered),
            Err(StreamError::AuthenticationFailed)
        );
        assert_eq!(
            read_hashed_blocks(&valid[..valid.len() - 1]),
            Err(StreamError::Invalid)
        );

        let mut residue = valid;
        residue.push(0);
        assert_eq!(read_hashed_blocks(&residue), Err(StreamError::Invalid));
    }

    #[test]
    fn hmac_blocks_require_integrity_terminal_and_no_residue() {
        let base = [7u8; 64];
        let valid = hmac_stream(&base, &[b"alpha", b"beta"]);
        assert_eq!(read_hmac_blocks(&valid, &base).unwrap(), b"alphabeta");

        let mut tampered = valid.clone();
        tampered[36] ^= 1;
        assert_eq!(
            read_hmac_blocks(&tampered, &base),
            Err(StreamError::AuthenticationFailed)
        );
        assert_eq!(
            read_hmac_blocks(&valid[..valid.len() - 1], &base),
            Err(StreamError::Invalid)
        );

        let mut residue = valid;
        residue.push(0);
        assert_eq!(read_hmac_blocks(&residue, &base), Err(StreamError::Invalid));
    }

    #[test]
    fn blocks_enforce_output_limit() {
        let hashed = hashed_stream(&[b"12345"]);
        assert_eq!(
            read_hashed_blocks_with_limit(&hashed, 4),
            Err(StreamError::Limit)
        );

        let base = [9u8; 64];
        let hmac = hmac_stream(&base, &[b"12345"]);
        assert_eq!(
            read_hmac_blocks_with_limit(&hmac, &base, 4),
            Err(StreamError::Limit)
        );
    }

    #[test]
    fn gzip_decode_enforces_limit_and_rejects_invalid_data() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&[42; 1025]).unwrap();
        let compressed = encoder.finish().unwrap();
        assert_eq!(
            decompress_gzip_with_limit(&compressed, 1024),
            Err(StreamError::Limit)
        );
        assert_eq!(
            decompress_gzip_with_limit(&compressed, 1025).unwrap(),
            vec![42; 1025]
        );
        assert_eq!(
            decompress_gzip_with_limit(b"not gzip", 1024),
            Err(StreamError::Invalid)
        );
    }

    #[test]
    fn inner_header_returns_binary_and_xml_ranges() {
        let stream_key = [13u8; 32];
        let raw = inner_header(&stream_key, b"attachment", b"<KeePassFile/>");
        let parsed = parse_inner_header(&raw).unwrap();
        assert_eq!(parsed.stream_id, 3);
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(parsed.protected_stream_key.unwrap())
                .unwrap(),
            stream_key
        );
        assert_eq!(parsed.binaries.len(), 1);
        let binary = &parsed.binaries[0];
        assert_eq!(&raw[binary.start..binary.start + binary.len], b"attachment");
        assert_eq!(&raw[parsed.xml_start..], b"<KeePassFile/>");

        for len in 0..raw.len() - b"<KeePassFile/>".len() {
            assert!(parse_inner_header(&raw[..len]).is_err());
        }
    }

    #[test]
    fn inner_header_enforces_attachment_limit_and_supported_streams() {
        let oversized = inner_header(&[1; 32], &vec![0; MAX_ATTACHMENT_BYTES + 1], b"xml");
        assert_eq!(parse_inner_header(&oversized), Err(StreamError::Limit));

        let mut unsupported = inner_header(&[1; 32], b"a", b"xml");
        unsupported[5..9].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(parse_inner_header(&unsupported), Err(StreamError::Invalid));
    }
}
