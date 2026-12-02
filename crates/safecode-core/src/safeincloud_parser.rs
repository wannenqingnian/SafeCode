use quick_xml::{
    escape::unescape,
    events::{BytesStart, Event},
    Reader,
};
use serde::Serialize;
use std::collections::HashMap;
use zeroize::{Zeroize, Zeroizing};

#[path = "safeincloud_xml_map.rs"]
mod xml_map;
pub use xml_map::map_xml;

const MAX_NODES: u32 = 1_000_000;
const MAX_DEPTH: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    InvalidFormat,
    XxeBlocked,
    Limit,
    AttachmentTooLarge,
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

fn start_element(event: BytesStart<'_>) -> Result<Element, ParseError> {
    let name = std::str::from_utf8(event.name().as_ref())
        .map_err(|_| ParseError::InvalidFormat)?
        .to_owned();
    if name.is_empty() {
        return Err(ParseError::InvalidFormat);
    }
    let mut attributes = Vec::new();
    for attr in event.attributes() {
        let attr = attr.map_err(|_| ParseError::InvalidFormat)?;
        let name = input_text(attr.key.as_ref())?.to_owned();
        let value = attr
            .unescape_value()
            .map_err(|_| ParseError::InvalidFormat)?
            .into_owned();
        attributes.push((name, value));
    }
    Ok(Element(name, attributes, Vec::new()))
}

fn finish_element(
    node: Element,
    stack: &mut [Element],
    root: &mut Option<Element>,
) -> Result<(), ParseError> {
    if let Some(parent) = stack.last_mut() {
        parent.2.push(Child::Element(node));
    } else if root.is_some() {
        return Err(ParseError::InvalidFormat);
    } else {
        *root = Some(node);
    }
    Ok(())
}

/// JSON tree of qualified names, attributes and unchanged credential text.
pub fn parse_xml(input: &[u8]) -> Result<Vec<u8>, ParseError> {
    let tree = xml_tree(input)?;
    serde_json::to_vec(&tree).map_err(|_| ParseError::InvalidFormat)
}

fn xml_tree(input: &[u8]) -> Result<Element, ParseError> {
    let source = input_text(input)?;
    if source.match_indices("<!").any(|(offset, _)| {
        let tail = &input[offset..];
        [b"<!DOCTYPE".as_slice(), b"<!ENTITY".as_slice()]
            .iter()
            .any(|marker| {
                tail.get(..marker.len())
                    .is_some_and(|part| part.eq_ignore_ascii_case(marker))
            })
    }) {
        return Err(ParseError::XxeBlocked);
    }

    let mut reader = Reader::from_str(source);
    let mut stack = Vec::new();
    let mut root = None;
    for _ in 0..MAX_NODES {
        let event = reader.read_event().map_err(|_| ParseError::InvalidFormat)?;
        let text = match event {
            Event::Eof => {
                if !stack.is_empty() {
                    return Err(ParseError::InvalidFormat);
                }
                return root.ok_or(ParseError::InvalidFormat);
            }
            Event::DocType(_) => return Err(ParseError::XxeBlocked),
            Event::Start(node) => {
                if stack.len() > MAX_DEPTH {
                    return Err(ParseError::Limit);
                }
                stack.push(start_element(node)?);
                None
            }
            Event::Empty(node) => {
                if stack.len() > MAX_DEPTH {
                    return Err(ParseError::Limit);
                }
                finish_element(start_element(node)?, &mut stack, &mut root)?;
                None
            }
            Event::End(_) => {
                let node = stack.pop().ok_or(ParseError::InvalidFormat)?;
                finish_element(node, &mut stack, &mut root)?;
                None
            }
            Event::Text(value) => {
                let raw = value.decode().map_err(|_| ParseError::InvalidFormat)?;
                Some(
                    unescape(&raw)
                        .map_err(|_| ParseError::InvalidFormat)?
                        .into_owned(),
                )
            }
            Event::CData(value) => {
                if stack.is_empty() {
                    return Err(ParseError::InvalidFormat);
                }
                Some(
                    value
                        .decode()
                        .map_err(|_| ParseError::InvalidFormat)?
                        .into_owned(),
                )
            }
            Event::GeneralRef(value) => {
                if stack.is_empty() {
                    return Err(ParseError::InvalidFormat);
                }
                let name = value.decode().map_err(|_| ParseError::InvalidFormat)?;
                Some(
                    unescape(&format!("&{name};"))
                        .map_err(|_| ParseError::InvalidFormat)?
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
                return Err(ParseError::InvalidFormat);
            }
        }
    }
    Err(ParseError::Limit)
}

/// JSON rows using SafeCode's existing CSV quoting and newline semantics.
pub fn parse_csv(input: &[u8]) -> Result<Vec<u8>, ParseError> {
    let rows = csv_rows(input)?;
    serde_json::to_vec(&*rows).map_err(|_| ParseError::InvalidFormat)
}

pub(crate) fn csv_rows(input: &[u8]) -> Result<Zeroizing<Vec<Vec<String>>>, ParseError> {
    let text = input_text(input)?;
    let mut chars = text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .chars()
        .peekable();
    let mut rows = Zeroizing::new(Vec::new());
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut cells = 0;
    while let Some(ch) = chars.next() {
        match ch {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            '"' => quoted = !quoted,
            ',' | '\n' if !quoted => {
                cells += 1;
                if cells >= MAX_NODES {
                    return Err(ParseError::Limit);
                }
                row.push(std::mem::take(&mut field));
                if ch == '\n' {
                    rows.push(std::mem::take(&mut row));
                }
            }
            '\r' if !quoted => {}
            _ => field.push(ch),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Ok(rows)
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct CsvCard<'a> {
    title: String,
    username: &'a str,
    password: &'a str,
    email: &'a str,
    phone: &'a str,
    notes: &'a str,
    totp_uri: &'a str,
    urls: Vec<&'a str>,
    tags: Vec<&'a str>,
    extra_fields: Vec<(&'a str, &'a str)>,
    unmapped_field_names: Vec<String>,
    item_type: u8,
}

fn trim_field(value: &str) -> &str {
    value.trim_matches(|ch: char| ch.is_whitespace() || ch == '\u{feff}')
}

fn csv_item_type(card: &CsvCard<'_>) -> u8 {
    item_type(
        &card.title,
        !card.urls.is_empty(),
        &card.password,
        &card.totp_uri,
        &card.notes,
        false,
    )
}

fn item_type(
    title: &str,
    has_urls: bool,
    password: &str,
    totp: &str,
    notes: &str,
    has_attachments: bool,
) -> u8 {
    let title = title.to_lowercase();
    let contains = |patterns: &[&str]| patterns.iter().any(|pattern| title.contains(pattern));
    if contains(&["visa", "mastercard", "银行卡", "信用卡", "credit card"]) {
        2
    } else if contains(&["wifi", "wi-fi"]) {
        5
    } else if contains(&["passport", "身份证", "护照"]) {
        3
    } else if has_urls || !password.is_empty() {
        0
    } else if !totp.is_empty() {
        10
    } else if has_attachments && notes.is_empty() {
        11
    } else if !notes.is_empty() {
        4
    } else {
        0
    }
}

/// Maps a SafeInCloud CSV export to cards. The caller assigns IDs and timestamps.
pub fn map_csv(input: &[u8]) -> Result<Vec<u8>, ParseError> {
    let rows = csv_rows(input)?;
    if rows.len() < 2 {
        return Err(ParseError::InvalidFormat);
    }
    let headers: Vec<_> = rows[0]
        .iter()
        .map(|value| {
            let value = trim_field(value);
            (value, value.to_lowercase())
        })
        .collect();
    let mut cards = Vec::new();
    for (index, row) in rows.iter().enumerate().skip(1) {
        if row.iter().all(|value| trim_field(value).is_empty()) {
            continue;
        }
        let mut card = CsvCard::default();
        let mut extra_indexes = HashMap::new();
        for ((header, lower), value) in headers.iter().zip(row) {
            let value = trim_field(value);
            if value.is_empty() {
                continue;
            }
            match lower.as_str() {
                "title" | "name" | "标题" => card.title = value.to_owned(),
                "login" | "username" | "用户名" => card.username = value,
                "password" | "密码" => card.password = value,
                "website" | "url" | "网址" => card.urls.push(value),
                "email" | "邮箱" => card.email = value,
                "phone" | "电话" => card.phone = value,
                "note" | "notes" | "备注" => card.notes = value,
                "otp" | "totp" | "one-time password" => card.totp_uri = value,
                "labels" | "tags" | "标签" => card.tags.extend(
                    value
                        .split([',', ';'])
                        .map(trim_field)
                        .filter(|tag| !tag.is_empty()),
                ),
                _ => {
                    let next_index = card.extra_fields.len();
                    let field_index = *extra_indexes.entry(*header).or_insert(next_index);
                    if field_index == next_index {
                        card.extra_fields.push((header, value));
                    } else {
                        card.extra_fields[field_index].1 = value;
                    }
                    card.unmapped_field_names.push(if card.title.is_empty() {
                        format!("第{}行 -> {header}", index + 1)
                    } else {
                        format!("{} -> {header}", card.title)
                    });
                }
            }
        }
        if card.title.is_empty() {
            card.title = card
                .urls
                .first()
                .map(|url| (*url).to_owned())
                .unwrap_or_else(|| format!("导入条目 #{index}"));
        }
        card.item_type = csv_item_type(&card);
        cards.push(card);
    }
    serde_json::to_vec(&cards).map_err(|_| ParseError::InvalidFormat)
}

fn input_text(input: &[u8]) -> Result<&str, ParseError> {
    if input.len() > crate::safeincloud::MAX_DECOMPRESSED_BYTES {
        return Err(ParseError::Limit);
    }
    std::str::from_utf8(input).map_err(|_| ParseError::InvalidFormat)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn xml_retains_qualified_names_and_mixed_text() {
        let xml = br#"<database xmlns:x="urn:test"><x:card x:title="A &amp; B"><notes>A<![CDATA[<B>]]><child/>C</notes></x:card></database>"#;
        let output: Value = serde_json::from_slice(&parse_xml(xml).unwrap()).unwrap();
        assert_eq!(output[2][0][0], "x:card");
        assert_eq!(output[2][0][1], json!([["x:title", "A & B"]]));
        assert_eq!(output[2][0][2][0][2][0], "A");
        assert_eq!(output[2][0][2][0][2][1], "<B>");
    }

    #[test]
    fn blocks_dtd_and_deep_xml() {
        assert_eq!(
            parse_xml(b"<!DOCTYPE database SYSTEM 'test'><database/>"),
            Err(ParseError::XxeBlocked)
        );
        let deep = format!("{}{}", "<x>".repeat(66), "</x>".repeat(66));
        assert_eq!(parse_xml(deep.as_bytes()), Err(ParseError::Limit));
        assert_eq!(parse_xml(b"<database>"), Err(ParseError::InvalidFormat));
    }

    #[test]
    fn csv_preserves_multiline_quotes_and_empty_fields() {
        let input = "\u{feff}Title,Notes,Other\r\n测试,\"a\r\n\"\"b\"\"\",\r\n";
        let output: Value = serde_json::from_slice(&parse_csv(input.as_bytes()).unwrap()).unwrap();
        assert_eq!(
            output,
            json!([["Title", "Notes", "Other"], ["测试", "a\r\n\"b\"", ""]])
        );
    }

    #[test]
    fn maps_csv_aliases_and_repeated_unknown_columns() {
        let input =
            "额外,标题,网址,标签,额外\r\nbefore,,https://example.invalid,\"a;b,a\",after\r\n";
        let output: Value = serde_json::from_slice(&map_csv(input.as_bytes()).unwrap()).unwrap();
        assert_eq!(output[0]["title"], "https://example.invalid");
        assert_eq!(output[0]["itemType"], 0);
        assert_eq!(output[0]["extraFields"], json!([["额外", "after"]]));
        assert_eq!(output[0]["tags"], json!(["a", "b", "a"]));
        assert_eq!(
            output[0]["unmappedFieldNames"],
            json!(["第2行 -> 额外", "第2行 -> 额外"])
        );
        assert_eq!(map_csv(b"Title"), Err(ParseError::InvalidFormat));
    }
}
