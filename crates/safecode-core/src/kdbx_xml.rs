use crate::crypto;
use crate::kdbx_crypto::{chacha_at, salsa_at};
use crate::kdbx_stream::{self, InnerHeader, StreamError};
use base64::Engine;
use quick_xml::{
    escape::unescape,
    events::{BytesStart, Event},
    Reader,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt::Write as _, path::Path};
use zeroize::{Zeroize, Zeroizing};

const MAX_NODES: u32 = 1_000_000;
const MAX_DEPTH: usize = 128;
const MAX_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdbxXmlError {
    Invalid,
    XxeBlocked,
    Limit,
    AuthenticationFailed,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParseParams {
    major_version: u16,
    minor_version: u16,
    stream_id: Option<u32>,
    protected_stream_key: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Database {
    major_version: u16,
    minor_version: u16,
    database_name: String,
    folders: Vec<Folder>,
    entries: Vec<Entry>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Folder {
    source_uuid: String,
    name: String,
    parent_source_uuid: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    source_uuid: String,
    folder_source_uuid: Option<String>,
    item_type: u8,
    payload: Payload,
    created_at_raw: Option<String>,
    updated_at_raw: Option<String>,
    attachments: Vec<Attachment>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Payload {
    title: String,
    username: String,
    password: String,
    urls: Vec<String>,
    notes: String,
    totp_uri: String,
    tags: Vec<String>,
    custom_fields: Vec<CustomField>,
    password_history: Vec<PasswordHistory>,
    import_source_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CustomField {
    label: String,
    value: String,
    is_protected: bool,
    field_type: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PasswordHistory {
    password: String,
    changed_at_raw: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Attachment {
    file_name: String,
    mime_type: &'static str,
    bytes: String,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Child {
    Text(String),
    Element(Element),
}

#[derive(Serialize)]
struct Element(String, Vec<(String, String)>, Vec<Child>);

impl Drop for Child {
    fn drop(&mut self) {
        if let Child::Text(text) = self {
            text.zeroize();
        }
    }
}

impl Drop for Element {
    fn drop(&mut self) {
        for (_, value) in &mut self.1 {
            value.zeroize();
        }
    }
}

impl Element {
    fn attribute(&self, name: &str) -> Option<&str> {
        self.1
            .iter()
            .find_map(|(key, value)| (key == name).then_some(value.as_str()))
    }

    fn child(&self, name: &str) -> Option<&Self> {
        self.2.iter().find_map(|child| match child {
            Child::Element(element) if element.0 == name => Some(element),
            _ => None,
        })
    }

    fn children<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.2.iter().filter_map(move |child| match child {
            Child::Element(element) if element.0 == name => Some(element),
            _ => None,
        })
    }

    fn text(&self) -> String {
        let mut output = String::new();
        self.append_text(&mut output);
        output
    }

    fn append_text(&self, output: &mut String) {
        for child in &self.2 {
            match child {
                Child::Text(text) => output.push_str(text),
                Child::Element(element) => element.append_text(output),
            }
        }
    }
}

pub fn parse_database_json(input: &[u8], params: &[u8]) -> Result<Vec<u8>, KdbxXmlError> {
    let params =
        serde_json::from_slice::<ParseParams>(params).map_err(|_| KdbxXmlError::Invalid)?;
    let database = parse_database(input, params)?;
    serde_json::to_vec(&database).map_err(|_| KdbxXmlError::Invalid)
}

fn parse_database(input: &[u8], params: ParseParams) -> Result<Database, KdbxXmlError> {
    if input.len() > kdbx_stream::MAX_DECOMPRESSED_BYTES {
        return Err(KdbxXmlError::Limit);
    }
    let (xml, mut binary_pool, stream) = if params.major_version == 4 {
        let inner = kdbx_stream::parse_inner_header(input).map_err(map_stream_error)?;
        let mut binaries = BTreeMap::new();
        for range in &inner.binaries {
            binaries.insert(
                range.index.to_string(),
                input[range.start..range.start + range.len].to_vec(),
            );
        }
        (
            &input[inner.xml_start..],
            binaries,
            ProtectedStream::from_inner(&inner)?,
        )
    } else if params.major_version == 3 {
        (
            input,
            BTreeMap::new(),
            ProtectedStream::new(
                params.stream_id.unwrap_or(0),
                params.protected_stream_key.as_deref(),
            )?,
        )
    } else {
        return Err(KdbxXmlError::Invalid);
    };

    let root = parse_xml_tree(xml)?;
    if root.0 != "KeePassFile" {
        return Err(KdbxXmlError::Invalid);
    }
    let meta = root.child("Meta");
    let database_name = meta
        .and_then(|value| value.child("DatabaseName"))
        .map(Element::text)
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "KeePass".to_owned());

    if let Some(binaries) = meta.and_then(|value| value.child("Binaries")) {
        for binary in binaries.children("Binary") {
            let Some(id) = binary.attribute("ID") else {
                continue;
            };
            let Ok(mut decoded) = decode_base64(&binary.text()) else {
                continue;
            };
            if binary
                .attribute("Compressed")
                .is_some_and(|value| value.eq_ignore_ascii_case("true"))
            {
                decoded = kdbx_stream::decompress_gzip(&decoded).map_err(map_stream_error)?;
            }
            if !decoded.is_empty() && decoded.len() <= MAX_ATTACHMENT_BYTES {
                binary_pool.insert(id.to_owned(), decoded);
            }
        }
    }

    let mut context = ParseContext {
        binary_pool,
        stream,
        folders: Vec::new(),
        entries: Vec::new(),
    };
    let root_group = root
        .child("Root")
        .and_then(|value| value.child("Group"))
        .ok_or(KdbxXmlError::Invalid)?;
    context.walk_group(root_group, None, true)?;
    Ok(Database {
        major_version: params.major_version,
        minor_version: params.minor_version,
        database_name,
        folders: context.folders,
        entries: context.entries,
    })
}

struct ParseContext {
    binary_pool: BTreeMap<String, Vec<u8>>,
    stream: ProtectedStream,
    folders: Vec<Folder>,
    entries: Vec<Entry>,
}

impl ParseContext {
    fn walk_group(
        &mut self,
        group: &Element,
        parent_uuid: Option<String>,
        is_root: bool,
    ) -> Result<(), KdbxXmlError> {
        let group_uuid = extract_uuid(group);
        let group_name = group
            .child("Name")
            .map(Element::text)
            .map(|value| value.trim().to_owned())
            .unwrap_or_default();
        let lower_name = group_name.to_lowercase();
        if !is_root && (lower_name == "recycle bin" || lower_name == "回收站") {
            return Ok(());
        }

        let mut current_folder = parent_uuid;
        if !is_root && !group_name.is_empty() {
            self.folders.push(Folder {
                source_uuid: group_uuid.clone(),
                name: group_name,
                parent_source_uuid: current_folder.clone(),
            });
            current_folder = Some(group_uuid);
        }

        // Protected fields form one stream in XML document order. Process
        // entries and child groups together so interleaved trees stay aligned.
        for child in &group.2 {
            let Child::Element(element) = child else {
                continue;
            };
            if element.0 == "Entry" {
                if let Some(entry) = self.parse_entry(element, current_folder.clone())? {
                    self.entries.push(entry);
                }
            } else if element.0 == "Group" {
                self.walk_group(element, current_folder.clone(), false)?;
            }
        }
        Ok(())
    }

    fn parse_entry(
        &mut self,
        entry: &Element,
        folder_uuid: Option<String>,
    ) -> Result<Option<Entry>, KdbxXmlError> {
        let entry_uuid = extract_uuid(entry);
        let mut title = String::new();
        let mut username = String::new();
        let mut password = String::new();
        let mut url = String::new();
        let mut notes = String::new();
        let mut totp_uri = String::new();
        let mut totp_secret = String::new();
        let mut custom_fields = Vec::new();

        for string in entry.children("String") {
            let Some(key) = string.child("Key") else {
                continue;
            };
            let key = key.text().trim().to_owned();
            let Some(value_element) = string.child("Value") else {
                continue;
            };
            if key.is_empty() {
                continue;
            }
            let is_protected = value_element
                .attribute("Protected")
                .is_some_and(|value| value.eq_ignore_ascii_case("true"));
            let raw = value_element.text();
            let value = if is_protected && !raw.is_empty() {
                self.stream.decrypt(&raw)?
            } else {
                raw
            };
            match key.as_str() {
                "Title" => title = value,
                "UserName" => username = value,
                "Password" => password = value,
                "URL" => url = value,
                "Notes" => notes = value,
                "otp" => totp_uri = value.trim().to_owned(),
                key if key.starts_with("TimeOtp-Secret") => totp_secret = value.trim().to_owned(),
                _ if !value.is_empty() => custom_fields.push(CustomField {
                    label: key,
                    value,
                    is_protected,
                    field_type: if is_protected { "password" } else { "text" },
                }),
                _ => {}
            }
        }
        if totp_uri.is_empty() && !totp_secret.is_empty() {
            let label = if title.is_empty() { "KeePass" } else { &title };
            totp_uri = format!(
                "otpauth://totp/{}?secret={}",
                percent_encode(label),
                totp_secret
            );
        }

        let mut password_history = Vec::new();
        if let Some(history) = entry.child("History") {
            for historic in history.children("Entry") {
                let mut historic_password = String::new();
                for string in historic.children("String") {
                    let Some(key) = string.child("Key") else {
                        continue;
                    };
                    let Some(value_element) = string.child("Value") else {
                        continue;
                    };
                    if key.text().trim() != "Password" {
                        continue;
                    }
                    let raw = value_element.text();
                    historic_password = if value_element
                        .attribute("Protected")
                        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
                        && !raw.is_empty()
                    {
                        self.stream.decrypt(&raw)?
                    } else {
                        raw
                    };
                }
                if !historic_password.is_empty() {
                    password_history.push(PasswordHistory {
                        password: historic_password,
                        changed_at_raw: element_time(historic, "LastModificationTime"),
                    });
                }
            }
        }

        let mut attachments = Vec::new();
        for binary in entry.children("Binary") {
            let file_name = binary
                .child("Key")
                .map(Element::text)
                .unwrap_or_else(|| "attachment.bin".to_owned());
            let file_name = basename(file_name.trim());
            let Some(value) = binary.child("Value") else {
                continue;
            };
            let bytes = if let Some(reference) = value.attribute("Ref") {
                self.binary_pool.get(reference).cloned()
            } else {
                decode_base64(&value.text()).ok()
            };
            let Some(bytes) = bytes else {
                continue;
            };
            if bytes.is_empty() || bytes.len() > MAX_ATTACHMENT_BYTES {
                continue;
            }
            attachments.push(Attachment {
                mime_type: guess_mime(&file_name),
                file_name,
                bytes: base64::engine::general_purpose::STANDARD.encode(bytes),
            });
        }

        let tags = entry
            .child("Tags")
            .map(Element::text)
            .unwrap_or_default()
            .split([';', ','])
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect();
        let created_at_raw = element_time(entry, "CreationTime");
        let updated_at_raw = element_time(entry, "LastModificationTime");
        let item_type = u8::from(
            !(username.is_empty() && password.is_empty() && url.is_empty() && !notes.is_empty()),
        );
        let item_type = if item_type == 0 { 4 } else { 0 };
        let title = if title.is_empty() {
            "KeePass 条目".to_owned()
        } else {
            title
        };
        Ok(Some(Entry {
            folder_source_uuid: folder_uuid,
            source_uuid: entry_uuid.clone(),
            item_type,
            created_at_raw,
            updated_at_raw,
            attachments,
            payload: Payload {
                title,
                username,
                password,
                urls: if url.is_empty() {
                    Vec::new()
                } else {
                    vec![url]
                },
                notes,
                totp_uri,
                tags,
                custom_fields,
                password_history,
                import_source_id: format!("kdbx:{entry_uuid}"),
            },
        }))
    }
}

struct ProtectedStream {
    kind: u8,
    key: Zeroizing<Vec<u8>>,
    nonce: Vec<u8>,
    offset: u64,
}

impl ProtectedStream {
    fn new(kind: u32, key: Option<&str>) -> Result<Self, KdbxXmlError> {
        let Some(key) = key.filter(|value| !value.is_empty()) else {
            return Ok(Self::none());
        };
        let key = decode_base64(key)?;
        Self::from_key(kind, &key)
    }

    fn from_inner(inner: &InnerHeader) -> Result<Self, KdbxXmlError> {
        let key = inner
            .protected_stream_key
            .as_deref()
            .map(decode_base64)
            .transpose()?;
        match key {
            Some(key) => Self::from_key(inner.stream_id, &key),
            None => Ok(Self::none()),
        }
    }

    fn from_key(kind: u32, key: &[u8]) -> Result<Self, KdbxXmlError> {
        match kind {
            2 => Ok(Self {
                kind: 2,
                key: Zeroizing::new(crypto::sha256(key).to_vec()),
                nonce: vec![0xe8, 0x30, 0x09, 0x4b, 0x97, 0x20, 0x5d, 0x2a],
                offset: 0,
            }),
            3 => {
                let hash = Zeroizing::new(crypto::sha512(key));
                Ok(Self {
                    kind: 3,
                    key: Zeroizing::new(hash[..32].to_vec()),
                    nonce: hash[32..44].to_vec(),
                    offset: 0,
                })
            }
            _ => Err(KdbxXmlError::Invalid),
        }
    }

    fn none() -> Self {
        Self {
            kind: 0,
            key: Zeroizing::new(Vec::new()),
            nonce: Vec::new(),
            offset: 0,
        }
    }

    fn decrypt(&mut self, encoded: &str) -> Result<String, KdbxXmlError> {
        let ciphertext = decode_base64(encoded)?;
        if ciphertext.is_empty() {
            return Ok(String::new());
        }
        let plaintext = match self.kind {
            2 => salsa_at(&ciphertext, &self.key, &self.nonce, self.offset),
            3 => chacha_at(&ciphertext, &self.key, &self.nonce, self.offset),
            _ => return Err(KdbxXmlError::Invalid),
        }
        .map_err(|_| KdbxXmlError::AuthenticationFailed)?;
        self.offset = self
            .offset
            .checked_add(ciphertext.len() as u64)
            .ok_or(KdbxXmlError::Limit)?;
        String::from_utf8(plaintext).map_err(|_| KdbxXmlError::Invalid)
    }
}

fn parse_xml_tree(input: &[u8]) -> Result<Element, KdbxXmlError> {
    let source = std::str::from_utf8(input).map_err(|_| KdbxXmlError::Invalid)?;
    if source.match_indices("<!").any(|(offset, _)| {
        let tail = &input[offset..];
        [b"<!DOCTYPE".as_slice(), b"<!ENTITY".as_slice()]
            .iter()
            .any(|marker| {
                tail.get(..marker.len())
                    .is_some_and(|part| part.eq_ignore_ascii_case(marker))
            })
    }) {
        return Err(KdbxXmlError::XxeBlocked);
    }

    let mut reader = Reader::from_str(source);
    let mut stack = Vec::new();
    let mut root = None;
    for _ in 0..MAX_NODES {
        let event = reader.read_event().map_err(|_| KdbxXmlError::Invalid)?;
        let text = match event {
            Event::Eof => {
                if !stack.is_empty() {
                    return Err(KdbxXmlError::Invalid);
                }
                return root.ok_or(KdbxXmlError::Invalid);
            }
            Event::DocType(_) => return Err(KdbxXmlError::XxeBlocked),
            Event::Start(node) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(KdbxXmlError::Limit);
                }
                stack.push(start_element(node)?);
                None
            }
            Event::Empty(node) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(KdbxXmlError::Limit);
                }
                finish_element(start_element(node)?, &mut stack, &mut root)?;
                None
            }
            Event::End(_) => {
                let node = stack.pop().ok_or(KdbxXmlError::Invalid)?;
                finish_element(node, &mut stack, &mut root)?;
                None
            }
            Event::Text(value) => {
                let raw = value.decode().map_err(|_| KdbxXmlError::Invalid)?;
                Some(
                    unescape(&raw)
                        .map_err(|_| KdbxXmlError::Invalid)?
                        .into_owned(),
                )
            }
            Event::CData(value) => Some(
                value
                    .decode()
                    .map_err(|_| KdbxXmlError::Invalid)?
                    .into_owned(),
            ),
            Event::GeneralRef(value) => {
                let name = value.decode().map_err(|_| KdbxXmlError::Invalid)?;
                Some(
                    unescape(&format!("&{name};"))
                        .map_err(|_| KdbxXmlError::Invalid)?
                        .into_owned(),
                )
            }
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) => None,
        };
        if let Some(text) = text {
            if let Some(parent) = stack.last_mut() {
                parent.2.push(Child::Text(text));
            } else if !text
                .bytes()
                .all(|ch| matches!(ch, b' ' | b'\r' | b'\n' | b'\t'))
            {
                return Err(KdbxXmlError::Invalid);
            }
        }
    }
    Err(KdbxXmlError::Limit)
}

fn start_element(event: BytesStart<'_>) -> Result<Element, KdbxXmlError> {
    let name = std::str::from_utf8(event.name().as_ref())
        .map_err(|_| KdbxXmlError::Invalid)?
        .to_owned();
    if name.is_empty() {
        return Err(KdbxXmlError::Invalid);
    }
    let mut attributes = Vec::new();
    for attribute in event.attributes() {
        let attribute = attribute.map_err(|_| KdbxXmlError::Invalid)?;
        let name = std::str::from_utf8(attribute.key.as_ref())
            .map_err(|_| KdbxXmlError::Invalid)?
            .to_owned();
        let value = attribute
            .unescape_value()
            .map_err(|_| KdbxXmlError::Invalid)?
            .into_owned();
        attributes.push((name, value));
    }
    Ok(Element(name, attributes, Vec::new()))
}

fn finish_element(
    node: Element,
    stack: &mut [Element],
    root: &mut Option<Element>,
) -> Result<(), KdbxXmlError> {
    if let Some(parent) = stack.last_mut() {
        parent.2.push(Child::Element(node));
    } else if root.is_some() {
        return Err(KdbxXmlError::Invalid);
    } else {
        *root = Some(node);
    }
    Ok(())
}

fn extract_uuid(element: &Element) -> String {
    let raw = element
        .child("UUID")
        .map(Element::text)
        .map(|value| value.trim().to_owned())
        .unwrap_or_default();
    if raw.is_empty() {
        return String::new();
    }
    let Ok(bytes) = decode_base64(&raw) else {
        return raw;
    };
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn element_time(element: &Element, name: &str) -> Option<String> {
    element
        .child("Times")
        .and_then(|times| times.child(name))
        .map(Element::text)
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn basename(value: &str) -> String {
    let value = value
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("attachment.bin")
        .trim();
    if value.is_empty() {
        "attachment.bin".to_owned()
    } else {
        value.to_owned()
    }
}

fn guess_mime(file_name: &str) -> &'static str {
    let extension = Path::new(file_name)
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match extension.as_str() {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "txt" => "text/plain",
        "json" => "application/json",
        _ => "application/octet-stream",
    }
}

fn decode_base64(value: &str) -> Result<Vec<u8>, KdbxXmlError> {
    let compact = value
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect::<String>();
    base64::engine::general_purpose::STANDARD
        .decode(compact)
        .map_err(|_| KdbxXmlError::Invalid)
}

fn percent_encode(value: &str) -> String {
    let mut output = String::new();
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(byte) {
            output.push(char::from(*byte));
        } else {
            let _ = write!(output, "%{byte:02X}");
        }
    }
    output
}

fn map_stream_error(error: StreamError) -> KdbxXmlError {
    match error {
        StreamError::Invalid => KdbxXmlError::Invalid,
        StreamError::AuthenticationFailed => KdbxXmlError::AuthenticationFailed,
        StreamError::Limit => KdbxXmlError::Limit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn protected(cipher: &mut ProtectedStream, value: &str) -> String {
        let plaintext = value.as_bytes();
        let encrypted = match cipher.kind {
            3 => chacha_at(plaintext, &cipher.key, &cipher.nonce, cipher.offset).unwrap(),
            _ => panic!("test expects ChaCha20"),
        };
        cipher.offset += plaintext.len() as u64;
        base64::engine::general_purpose::STANDARD.encode(encrypted)
    }

    fn fixture_with_protected_values() -> (Vec<u8>, Vec<u8>) {
        let stream_key = vec![17u8; 32];
        let stream_key_encoded = base64::engine::general_purpose::STANDARD.encode(&stream_key);
        let mut cipher = ProtectedStream::new(3, Some(&stream_key_encoded)).unwrap();
        let password = protected(&mut cipher, "current password 中文");
        let historic = protected(&mut cipher, "historic password");
        let root_password = protected(&mut cipher, "root entry after child group");
        let xml = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<KeePassFile>
  <Meta><DatabaseName>Rust Fixture</DatabaseName></Meta>
  <Root><Group><Name>Root</Name>
    <Group><UUID>AQIDBAUGBwgJCgsMDQ4PEA==</UUID><Name>Work</Name>
      <Entry><UUID>ERISFBUWFxgZGhscHR4fIA==</UUID>
        <String><Key>Title</Key><Value>Portal &amp; SSH</Value></String>
        <String><Key>UserName</Key><Value>alice</Value></String>
        <String><Key>Password</Key><Value Protected="True">{password}</Value></String>
        <String><Key>URL</Key><Value>https://example.com</Value></String>
        <String><Key>Notes</Key><Value>Line one
Line two</Value></String>
        <String><Key>Custom</Key><Value>value</Value></String>
        <Binary><Key>folder\\note.txt</Key><Value>{}</Value></Binary>
        <Tags>work, ssh</Tags>
        <Times><CreationTime>2026-01-02T03:04:05Z</CreationTime><LastModificationTime>2026-01-03T04:05:06Z</LastModificationTime></Times>
        <History><Entry>
          <String><Key>Password</Key><Value Protected="True">{historic}</Value></String>
          <Times><LastModificationTime>2025-12-01T00:00:00Z</LastModificationTime></Times>
        </Entry></History>
      </Entry>
    </Group>
    <Entry>
      <UUID>IiMkJSYnKCkqKywtLi8w</UUID>
      <String><Key>Title</Key><Value>Root after group</Value></String>
      <String><Key>UserName</Key><Value>root-entry</Value></String>
      <String><Key>Password</Key><Value Protected="True">{root_password}</Value></String>
    </Entry>
  </Group></Root>
</KeePassFile>"#,
            base64::engine::general_purpose::STANDARD.encode(b"attachment")
        );
        let params = serde_json::to_vec(&json!({
            "majorVersion": 3,
            "minorVersion": 1,
            "streamId": 3,
            "protectedStreamKey": stream_key_encoded,
        }))
        .unwrap();
        (xml.into_bytes(), params)
    }

    #[test]
    fn maps_folders_entries_history_fields_and_attachments() {
        let (xml, params) = fixture_with_protected_values();
        let parsed = parse_database_json(&xml, &params).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&parsed).unwrap();
        assert_eq!(value["databaseName"], "Rust Fixture");
        assert_eq!(value["folders"][0]["name"], "Work");
        let entries = value["entries"].as_array().unwrap();
        let entry = entries
            .iter()
            .find(|entry| entry["payload"]["title"] == "Portal & SSH")
            .unwrap();
        assert_eq!(entry["payload"]["title"], "Portal & SSH");
        assert_eq!(entry["payload"]["password"], "current password 中文");
        assert_eq!(
            entry["payload"]["passwordHistory"][0]["password"],
            "historic password"
        );
        assert_eq!(entry["payload"]["customFields"][0]["label"], "Custom");
        assert_eq!(entry["payload"]["tags"][1], "ssh");
        assert_eq!(entry["attachments"][0]["fileName"], "note.txt");
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(entry["attachments"][0]["bytes"].as_str().unwrap())
                .unwrap(),
            b"attachment"
        );
        let root_entry = entries
            .iter()
            .find(|entry| entry["payload"]["title"] == "Root after group")
            .unwrap();
        assert_eq!(
            root_entry["payload"]["password"],
            "root entry after child group"
        );
    }

    #[test]
    fn parses_kdbx_four_inner_header_and_xml() {
        let stream_key = vec![13u8; 32];
        let stream_key_encoded = base64::engine::general_purpose::STANDARD.encode(&stream_key);
        let mut cipher = ProtectedStream::new(3, Some(&stream_key_encoded)).unwrap();
        let password = protected(&mut cipher, "inner password");
        let xml = format!(
            r#"<KeePassFile><Meta><DatabaseName>Inner</DatabaseName></Meta><Root><Group><Name>Root</Name><Entry><UUID>AQID</UUID><String><Key>Password</Key><Value Protected="True">{password}</Value></String><Binary><Key>key.bin</Key><Value Ref="0"/></Binary></Entry></Group></Root></KeePassFile>"#
        );
        let field = |id: u8, value: &[u8]| {
            let mut output = vec![id];
            output.extend_from_slice(&(value.len() as u32).to_le_bytes());
            output.extend_from_slice(value);
            output
        };
        let mut inner = Vec::new();
        inner.extend_from_slice(&field(1, &3u32.to_le_bytes()));
        inner.extend_from_slice(&field(2, &stream_key));
        let mut binary = vec![0];
        binary.extend_from_slice(b"inner attachment");
        inner.extend_from_slice(&field(3, &binary));
        inner.extend_from_slice(&field(0, &[]));
        inner.extend_from_slice(xml.as_bytes());
        let params = serde_json::to_vec(&json!({"majorVersion":4,"minorVersion":0})).unwrap();
        let parsed = parse_database_json(&inner, &params).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&parsed).unwrap();
        assert_eq!(value["entries"][0]["payload"]["password"], "inner password");
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(
                    value["entries"][0]["attachments"][0]["bytes"]
                        .as_str()
                        .unwrap()
                )
                .unwrap(),
            b"inner attachment"
        );
    }

    #[test]
    fn rejects_xxe_and_missing_protected_streams() {
        let params =
            serde_json::to_vec(&json!({"majorVersion":3,"minorVersion":1,"streamId":0})).unwrap();
        let xxe = br#"<!DOCTYPE KeePassFile [<!ENTITY x "secret">]><KeePassFile/>"#;
        assert_eq!(
            parse_database_json(xxe, &params),
            Err(KdbxXmlError::XxeBlocked)
        );

        let xml = br#"<KeePassFile><Meta/><Root><Group><Name>Root</Name><Entry><String><Key>Password</Key><Value Protected="True">AQID</Value></String></Entry></Group></Root></KeePassFile>"#;
        assert_eq!(
            parse_database_json(xml, &params),
            Err(KdbxXmlError::Invalid)
        );
    }
}
