use crate::safeincloud_parser;
use quick_xml::{
    escape::{escape, unescape},
    events::Event,
    Reader,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

const MAX_INPUT: usize = 256 * 1024 * 1024;
const MAX_NODES: usize = 1_000_000;
const MAX_DEPTH: usize = 96;

#[derive(Debug)]
pub enum GeneralImportError {
    InvalidSource,
    InvalidFormat,
    XxeBlocked,
    Limit,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportItem {
    id: String,
    #[serde(rename = "type")]
    item_type: String,
    is_favorite: bool,
    updated_at: String,
    payload: Value,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportRequest {
    exported_at: String,
    items: Vec<ExportItem>,
}

#[derive(Default)]
struct PortablePayload {
    title: String,
    username: String,
    password: String,
    urls: Vec<String>,
    email: String,
    phone: String,
    notes: String,
    totp_uri: String,
    tags: Vec<String>,
    custom_fields: Vec<Value>,
    extra_fields: Value,
}

impl PortablePayload {
    fn into_value(self) -> Value {
        json!({
            "title": self.title,
            "username": self.username,
            "password": self.password,
            "urls": self.urls,
            "email": self.email,
            "phone": self.phone,
            "notes": self.notes,
            "totpUri": self.totp_uri,
            "tags": self.tags,
            "customFields": self.custom_fields,
            "extraFields": self.extra_fields,
        })
    }
}

fn source_name(source: u8) -> Option<&'static str> {
    Some(match source {
        0 => "bitwardenJson",
        1 => "bitwardenCsv",
        2 => "onePasswordCsv",
        3 => "keepassXml",
        4 => "lastPassCsv",
        5 => "browserCsv",
        6 => "safeInCloudXml",
        7 => "genericJson",
        8 => "genericCsv",
        _ => return None,
    })
}

fn item_type_name(code: i64) -> &'static str {
    match code {
        1 => "appLogin",
        2 => "bankCard",
        3 => "identity",
        4 => "secureNote",
        5 => "wifi",
        6 => "sshKey",
        7 => "apiKey",
        8 => "softwareLicense",
        9 => "databaseCredential",
        10 => "totpOnly",
        11 => "encryptedAttachment",
        _ => "websiteLogin",
    }
}

fn string_field<'a>(object: &'a Map<String, Value>, key: &str) -> &'a str {
    object.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn bool_field(object: &Map<String, Value>, key: &str) -> bool {
    object.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn array_field(object: &Map<String, Value>, key: &str) -> Vec<Value> {
    object
        .get(key)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn parsed_item(
    item_type: &str,
    is_favorite: bool,
    payload: PortablePayload,
    created_at: Option<Value>,
    updated_at: Option<Value>,
) -> Value {
    json!({
        "type": item_type,
        "isFavorite": is_favorite,
        "payload": payload.into_value(),
        "createdAt": created_at,
        "updatedAt": updated_at,
    })
}

fn parse_bitwarden_json(content: &[u8]) -> Result<Vec<Value>, GeneralImportError> {
    let root: Value =
        serde_json::from_slice(content).map_err(|_| GeneralImportError::InvalidFormat)?;
    let raw_items = root
        .as_object()
        .and_then(|root| root.get("items"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut output = Vec::new();
    for raw in raw_items {
        let Some(raw) = raw.as_object() else {
            continue;
        };
        let login = raw.get("login").and_then(Value::as_object);
        let urls = login
            .and_then(|login| login.get("uris"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .map(|uri| string_field(uri, "uri").trim())
            .filter(|uri| !uri.is_empty())
            .map(str::to_owned)
            .collect();
        let custom_fields = raw
            .get("fields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .map(|field| {
                json!({
                    "id": "",
                    "label": field.get("name").and_then(Value::as_str).unwrap_or("字段"),
                    "value": string_field(field, "value"),
                    "isProtected": field.get("type").and_then(Value::as_i64).unwrap_or(0) == 1,
                })
            })
            .collect();
        output.push(parsed_item(
            match raw.get("type").and_then(Value::as_i64).unwrap_or(1) {
                2 => "secureNote",
                3 => "bankCard",
                4 => "identity",
                _ => "websiteLogin",
            },
            bool_field(raw, "favorite"),
            PortablePayload {
                title: raw
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("Bitwarden 条目")
                    .to_owned(),
                username: login
                    .map(|login| string_field(login, "username").to_owned())
                    .unwrap_or_default(),
                password: login
                    .map(|login| string_field(login, "password").to_owned())
                    .unwrap_or_default(),
                urls,
                notes: string_field(raw, "notes").to_owned(),
                totp_uri: login
                    .map(|login| string_field(login, "totp").to_owned())
                    .unwrap_or_default(),
                custom_fields,
                extra_fields: json!({}),
                ..PortablePayload::default()
            },
            None,
            None,
        ));
    }
    Ok(output)
}

fn parse_generic_json(content: &[u8]) -> Result<Vec<Value>, GeneralImportError> {
    let root: Value =
        serde_json::from_slice(content).map_err(|_| GeneralImportError::InvalidFormat)?;
    let raw_items = if let Some(items) = root.as_array() {
        items.clone()
    } else {
        root.as_object()
            .and_then(|root| root.get("items"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let mut output = Vec::new();
    for raw in raw_items {
        let Some(raw) = raw.as_object() else {
            continue;
        };
        let payload = raw
            .get("payload")
            .filter(|payload| payload.is_object())
            .cloned()
            .unwrap_or_else(|| Value::Object(raw.clone()));
        let item_type = raw
            .get("type")
            .and_then(Value::as_str)
            .filter(|name| {
                matches!(
                    *name,
                    "websiteLogin"
                        | "appLogin"
                        | "bankCard"
                        | "identity"
                        | "secureNote"
                        | "wifi"
                        | "sshKey"
                        | "apiKey"
                        | "softwareLicense"
                        | "databaseCredential"
                        | "totpOnly"
                        | "encryptedAttachment"
                )
            })
            .unwrap_or("websiteLogin");
        output.push(json!({
            "type": item_type,
            "isFavorite": bool_field(raw, "isFavorite"),
            "payload": payload,
            "createdAt": null,
            "updatedAt": null,
        }));
    }
    Ok(output)
}

fn local_name(bytes: &[u8]) -> Result<String, GeneralImportError> {
    let name = std::str::from_utf8(bytes).map_err(|_| GeneralImportError::InvalidFormat)?;
    Ok(name
        .rsplit_once(':')
        .map(|(_, local)| local)
        .unwrap_or(name)
        .to_owned())
}

fn decode_xml_text(text: &[u8]) -> Result<String, GeneralImportError> {
    let raw = std::str::from_utf8(text).map_err(|_| GeneralImportError::InvalidFormat)?;
    unescape(raw)
        .map(|text| text.into_owned())
        .map_err(|_| GeneralImportError::InvalidFormat)
}

#[derive(Default)]
struct KeepassEntry {
    title: String,
    username: String,
    password: String,
    url: String,
    notes: String,
    totp: String,
    extras: Map<String, Value>,
}

impl KeepassEntry {
    fn add(&mut self, key: &str, value: String) {
        match key.to_ascii_lowercase().as_str() {
            "title" => self.title = value,
            "username" => self.username = value,
            "password" => self.password = value,
            "url" => self.url = value,
            "notes" => self.notes = value,
            "otp" | "totp" => self.totp = value,
            _ if !key.is_empty() => {
                self.extras.insert(key.to_owned(), Value::String(value));
            }
            _ => {}
        }
    }

    fn finish(self) -> Option<Value> {
        if self.title.is_empty() && self.username.is_empty() && self.password.is_empty() {
            return None;
        }
        Some(parsed_item(
            if self.url.is_empty() {
                "secureNote"
            } else {
                "websiteLogin"
            },
            false,
            PortablePayload {
                title: if self.title.is_empty() {
                    "KeePass 条目".to_owned()
                } else {
                    self.title
                },
                username: self.username,
                password: self.password,
                urls: if self.url.is_empty() {
                    Vec::new()
                } else {
                    vec![self.url]
                },
                notes: self.notes,
                totp_uri: self.totp,
                extra_fields: Value::Object(self.extras),
                ..PortablePayload::default()
            },
            None,
            None,
        ))
    }
}

fn parse_keepass_xml(content: &[u8]) -> Result<Vec<Value>, GeneralImportError> {
    if content.len() > MAX_INPUT {
        return Err(GeneralImportError::Limit);
    }
    let source = std::str::from_utf8(content).map_err(|_| GeneralImportError::InvalidFormat)?;
    let upper = source.to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        return Err(GeneralImportError::XxeBlocked);
    }

    let mut reader = Reader::from_str(source);
    let mut depth = 0usize;
    let mut nodes = 0usize;
    let mut entry: Option<KeepassEntry> = None;
    let mut string_pair: Option<(String, String)> = None;
    let mut capture: Option<(String, String)> = None;
    let mut output = Vec::new();
    loop {
        nodes += 1;
        if nodes > MAX_NODES {
            return Err(GeneralImportError::Limit);
        }
        match reader
            .read_event()
            .map_err(|_| GeneralImportError::InvalidFormat)?
        {
            Event::Eof => break,
            Event::Start(start) => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(GeneralImportError::Limit);
                }
                let name = local_name(start.name().as_ref())?;
                if name == "Entry" {
                    entry = Some(KeepassEntry::default());
                } else if name == "String" && entry.is_some() {
                    string_pair = Some((String::new(), String::new()));
                } else if string_pair.is_some() && matches!(name.as_str(), "Key" | "Value") {
                    capture = Some((name, String::new()));
                }
            }
            Event::Empty(start) => {
                let _ = local_name(start.name().as_ref())?;
            }
            Event::End(end) => {
                let name = local_name(end.name().as_ref())?;
                if capture.as_ref().is_some_and(|(key, _)| *key == name) {
                    let (key, value) = capture.take().unwrap();
                    if let Some(pair) = &mut string_pair {
                        if key == "Key" {
                            pair.0 = value;
                        } else {
                            pair.1 = value;
                        }
                    }
                } else if name == "String" {
                    if let (Some(mut pair), Some(entry)) = (string_pair.take(), entry.as_mut()) {
                        pair.0 = pair.0.trim().to_owned();
                        if !pair.1.is_empty() {
                            entry.add(&pair.0, pair.1);
                        }
                    }
                } else if name == "Entry" {
                    if let Some(entry) = entry.take() {
                        if let Some(item) = entry.finish() {
                            output.push(item);
                        }
                    }
                }
                depth = depth.saturating_sub(1);
            }
            Event::Text(text) => {
                if let Some((_, value)) = &mut capture {
                    value.push_str(&decode_xml_text(text.as_ref())?);
                }
            }
            Event::CData(text) => {
                if let Some((_, value)) = &mut capture {
                    value.push_str(
                        std::str::from_utf8(text.as_ref())
                            .map_err(|_| GeneralImportError::InvalidFormat)?,
                    );
                }
            }
            Event::GeneralRef(reference) => {
                if let Some((_, value)) = &mut capture {
                    let name = std::str::from_utf8(reference.as_ref())
                        .map_err(|_| GeneralImportError::InvalidFormat)?;
                    value.push_str(
                        &unescape(&format!("&{name};"))
                            .map_err(|_| GeneralImportError::InvalidFormat)?,
                    );
                }
            }
            Event::DocType(_) => return Err(GeneralImportError::XxeBlocked),
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) => {}
        }
    }
    Ok(output)
}

fn trim_cell(value: &str) -> &str {
    value.trim_matches(|character: char| character.is_whitespace() || character == '\u{feff}')
}

fn url_host(raw: &str) -> String {
    if let Some((_, tail)) = raw.split_once("://") {
        let authority = tail.split(['/', '?', '#']).next().unwrap_or_default();
        let host = authority.rsplit('@').next().unwrap_or_default();
        let host = if host.starts_with('[') {
            host.split(']')
                .next()
                .unwrap_or(host)
                .trim_start_matches('[')
        } else {
            host.split(':').next().unwrap_or(host)
        };
        if !host.is_empty() {
            return host.to_ascii_lowercase();
        }
    }
    raw.to_owned()
}

fn parse_standard_csv(content: &[u8]) -> Result<Vec<Value>, GeneralImportError> {
    let rows = safeincloud_parser::csv_rows(content).map_err(|error| match error {
        safeincloud_parser::ParseError::Limit => GeneralImportError::Limit,
        _ => GeneralImportError::InvalidFormat,
    })?;
    if rows.len() < 2 {
        return Ok(Vec::new());
    }
    let headers: Vec<String> = rows[0]
        .iter()
        .map(|header| trim_cell(header).to_ascii_lowercase())
        .collect();
    let mut output = Vec::new();
    for (index, row) in rows.iter().enumerate().skip(1) {
        if row.iter().all(|cell| trim_cell(cell).is_empty()) {
            continue;
        }
        let mut payload = PortablePayload::default();
        let mut favorite = false;
        for (header, value) in headers.iter().zip(row.iter()) {
            let value = trim_cell(value);
            if value.is_empty() {
                continue;
            }
            match header.as_str() {
                "name" | "title" | "标题" => payload.title = value.to_owned(),
                "username" | "login_username" | "login" | "用户名" => {
                    payload.username = value.to_owned()
                }
                "password" | "login_password" | "密码" => payload.password = value.to_owned(),
                "url" | "login_uri" | "website" | "网址" => payload.urls = vec![value.to_owned()],
                "email" | "e-mail" | "邮箱" => payload.email = value.to_owned(),
                "note" | "notes" | "extra" | "备注" => payload.notes = value.to_owned(),
                "totp" | "login_totp" | "otp" | "otpauth" => payload.totp_uri = value.to_owned(),
                "favorite" | "fav" | "收藏" => {
                    favorite = value == "1" || value.eq_ignore_ascii_case("true")
                }
                "grouping" | "folder" | "tags" | "标签" => payload.tags.extend(
                    value
                        .split([',', ';'])
                        .map(trim_cell)
                        .filter(|tag| !tag.is_empty())
                        .map(str::to_owned),
                ),
                _ => {}
            }
        }
        if payload.title.is_empty() {
            payload.title = payload
                .urls
                .first()
                .map(|url| url_host(url))
                .filter(|title| !title.is_empty())
                .unwrap_or_else(|| format!("CSV 条目 #{index}"));
        }
        payload.extra_fields = json!({});
        output.push(parsed_item("websiteLogin", favorite, payload, None, None));
    }
    Ok(output)
}

fn parse_safeincloud_xml(content: &[u8]) -> Result<Vec<Value>, GeneralImportError> {
    let mapped = crate::safeincloud_parser::map_xml(content).map_err(|error| match error {
        safeincloud_parser::ParseError::XxeBlocked => GeneralImportError::XxeBlocked,
        safeincloud_parser::ParseError::Limit
        | safeincloud_parser::ParseError::AttachmentTooLarge => GeneralImportError::Limit,
        safeincloud_parser::ParseError::InvalidFormat => GeneralImportError::InvalidFormat,
    })?;
    let root: Value =
        serde_json::from_slice(&mapped).map_err(|_| GeneralImportError::InvalidFormat)?;
    let cards = root
        .get("cards")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut output = Vec::new();
    for card in cards {
        let Some(card) = card.as_object() else {
            continue;
        };
        if bool_field(card, "isTemplate") {
            continue;
        }
        let source_uuid = card
            .get("sourceUuid")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let extra_fields: Map<String, Value> = array_field(card, "extraFields")
            .into_iter()
            .filter_map(|pair| {
                let pair = pair.as_array()?;
                let key = pair.first()?.as_str()?;
                let value = pair.get(1)?.as_str()?;
                Some((key.to_owned(), Value::String(value.to_owned())))
            })
            .collect();
        let password_history: Vec<Value> = array_field(card, "passwordHistory")
            .into_iter()
            .filter_map(|history| {
                let history = history.as_object()?;
                Some(json!({
                    "password": string_field(history, "password"),
                    "changedAt": history.get("date").cloned().unwrap_or(Value::Null),
                }))
            })
            .collect();
        let custom_fields: Vec<Value> = array_field(card, "customFields")
            .into_iter()
            .filter_map(|field| field.as_object().cloned())
            .map(|field| {
                json!({
                    "id": "",
                    "label": string_field(&field, "label"),
                    "value": string_field(&field, "value"),
                    "isProtected": bool_field(&field, "isProtected"),
                })
            })
            .collect();
        output.push(json!({
            "type": item_type_name(card.get("itemType").and_then(Value::as_i64).unwrap_or(0)),
            "isFavorite": bool_field(card, "isFavorite"),
            "payload": json!({
                "title": string_field(card, "title"),
                "username": string_field(card, "username"),
                "password": string_field(card, "password"),
                "urls": array_field(card, "urls"),
                "email": string_field(card, "email"),
                "phone": string_field(card, "phone"),
                "notes": string_field(card, "notes"),
                "totpUri": string_field(card, "totpUri"),
                "tags": array_field(card, "tags"),
                "customFields": custom_fields,
                "passwordHistory": password_history,
                "extraFields": extra_fields,
                "iconName": card.get("iconName").cloned().unwrap_or(Value::Null),
                "colorHex": card.get("colorHex").cloned().unwrap_or(Value::Null),
                "importSourceId": if source_uuid.is_empty() { Value::Null } else { Value::String(format!("sic:{source_uuid}")) },
            }),
            "createdAt": card.get("created").cloned().unwrap_or(Value::Null),
            "updatedAt": card.get("updated").cloned().unwrap_or(Value::Null),
            "deletedAt": card.get("updated").cloned().filter(|_| bool_field(card, "isDeleted")),
        }));
    }
    Ok(output)
}

pub fn parse_source(source: u8, content: &[u8]) -> Result<Vec<u8>, GeneralImportError> {
    source_name(source).ok_or(GeneralImportError::InvalidSource)?;
    if content.len() > MAX_INPUT {
        return Err(GeneralImportError::Limit);
    }
    let items = match source {
        0 => parse_bitwarden_json(content)?,
        1 | 2 | 4 | 5 | 8 => parse_standard_csv(content)?,
        3 => parse_keepass_xml(content)?,
        6 => parse_safeincloud_xml(content)?,
        7 => parse_generic_json(content)?,
        _ => return Err(GeneralImportError::InvalidSource),
    };
    serde_json::to_vec(&items).map_err(|_| GeneralImportError::InvalidFormat)
}

fn payload_object(item: &ExportItem) -> Map<String, Value> {
    item.payload.as_object().cloned().unwrap_or_default()
}

fn payload_string(payload: &Map<String, Value>, key: &str) -> String {
    payload
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn payload_strings(payload: &Map<String, Value>, key: &str) -> Vec<String> {
    payload
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

type PayloadCustomField = (String, String, bool);

fn payload_custom_fields(payload: &Map<String, Value>) -> Vec<PayloadCustomField> {
    payload
        .get("customFields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .map(|field| {
            (
                string_field(field, "label").to_owned(),
                string_field(field, "value").to_owned(),
                bool_field(field, "isProtected"),
            )
        })
        .collect()
}

fn payload_extra_fields(payload: &Map<String, Value>) -> Vec<(String, String)> {
    payload
        .get("extraFields")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|fields| fields.iter())
        .filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_owned())))
        .collect()
}

fn csv_escape(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

fn csv_line(values: impl IntoIterator<Item = String>) -> String {
    let mut line = values
        .into_iter()
        .map(|value| csv_escape(&value))
        .collect::<Vec<_>>()
        .join(",");
    line.push('\n');
    line
}

fn export_plaintext_json(request: &ExportRequest) -> Result<String, GeneralImportError> {
    let items: Vec<Value> = request
        .items
        .iter()
        .map(|item| {
            json!({
                "type": item.item_type,
                "isFavorite": item.is_favorite,
                "payload": item.payload,
            })
        })
        .collect();
    serde_json::to_string_pretty(&json!({
        "warning": "PLAINTEXT EXPORT - HANDLE WITH EXTREME CARE",
        "exportedAt": request.exported_at,
        "items": items,
    }))
    .map_err(|_| GeneralImportError::InvalidFormat)
}

fn export_plaintext_csv(request: &ExportRequest) -> String {
    let mut output = csv_line(
        [
            "title", "username", "password", "url", "email", "totp", "tags", "notes",
        ]
        .map(str::to_owned),
    );
    for item in &request.items {
        let payload = payload_object(item);
        output.push_str(&csv_line([
            payload_string(&payload, "title"),
            payload_string(&payload, "username"),
            payload_string(&payload, "password"),
            payload_strings(&payload, "urls")
                .first()
                .cloned()
                .unwrap_or_default(),
            payload_string(&payload, "email"),
            payload_string(&payload, "totpUri"),
            payload_strings(&payload, "tags").join(";"),
            payload_string(&payload, "notes"),
        ]));
    }
    output
}

fn optional_string(value: String) -> Value {
    if value.is_empty() {
        Value::Null
    } else {
        Value::String(value)
    }
}

fn export_bitwarden_json(request: &ExportRequest) -> Result<String, GeneralImportError> {
    let items: Vec<Value> = request
        .items
        .iter()
        .map(|item| {
            let payload = payload_object(item);
            let bw_type = match item.item_type.as_str() {
                "secureNote" => 2,
                "bankCard" => 3,
                "identity" => 4,
                _ => 1,
            };
            let fields: Vec<Value> = payload_custom_fields(&payload)
                .into_iter()
                .map(|(label, value, protected)| {
                    json!({
                        "name": label,
                        "value": value,
                        "type": if protected { 1 } else { 0 },
                    })
                })
                .chain(
                    payload_extra_fields(&payload)
                        .into_iter()
                        .map(|(key, value)| json!({"name": key, "value": value, "type": 0})),
                )
                .collect();
            let mut value = json!({
                "id": item.id,
                "type": bw_type,
                "name": payload_string(&payload, "title"),
                "notes": optional_string(payload_string(&payload, "notes")),
                "favorite": item.is_favorite,
                "fields": fields,
            });
            if bw_type == 1 {
                value.as_object_mut().unwrap().insert(
                    "login".to_owned(),
                    json!({
                        "uris": payload_strings(&payload, "urls").into_iter().map(|uri| json!({"match": null, "uri": uri})).collect::<Vec<_>>(),
                        "username": optional_string(payload_string(&payload, "username")),
                        "password": optional_string(payload_string(&payload, "password")),
                        "totp": optional_string(payload_string(&payload, "totpUri")),
                    }),
                );
            }
            value
        })
        .collect();
    serde_json::to_string_pretty(&json!({
        "encrypted": false,
        "folders": [],
        "items": items,
    }))
    .map_err(|_| GeneralImportError::InvalidFormat)
}

fn export_bitwarden_csv(request: &ExportRequest) -> String {
    let mut output = csv_line(
        [
            "folder",
            "favorite",
            "type",
            "name",
            "notes",
            "fields",
            "reprompt",
            "login_uri",
            "login_username",
            "login_password",
            "login_totp",
        ]
        .map(str::to_owned),
    );
    for item in &request.items {
        let payload = payload_object(item);
        let fields = payload_custom_fields(&payload)
            .into_iter()
            .map(|(label, value, _)| format!("{label}: {value}"))
            .collect::<Vec<_>>()
            .join("\n");
        output.push_str(&csv_line([
            payload_strings(&payload, "tags")
                .first()
                .cloned()
                .unwrap_or_default(),
            if item.is_favorite {
                "1".to_owned()
            } else {
                String::new()
            },
            if item.item_type == "secureNote" {
                "note".to_owned()
            } else {
                "login".to_owned()
            },
            payload_string(&payload, "title"),
            payload_string(&payload, "notes"),
            fields,
            "0".to_owned(),
            payload_strings(&payload, "urls")
                .first()
                .cloned()
                .unwrap_or_default(),
            payload_string(&payload, "username"),
            payload_string(&payload, "password"),
            payload_string(&payload, "totpUri"),
        ]));
    }
    output
}

fn export_one_password_csv(request: &ExportRequest) -> String {
    let mut output = csv_line(
        [
            "Title", "Url", "Username", "Password", "OTPAuth", "Favorite", "Tags", "Notes",
        ]
        .map(str::to_owned),
    );
    for item in &request.items {
        let payload = payload_object(item);
        output.push_str(&csv_line([
            payload_string(&payload, "title"),
            payload_strings(&payload, "urls")
                .first()
                .cloned()
                .unwrap_or_default(),
            payload_string(&payload, "username"),
            payload_string(&payload, "password"),
            payload_string(&payload, "totpUri"),
            item.is_favorite.to_string(),
            payload_strings(&payload, "tags").join(";"),
            payload_string(&payload, "notes"),
        ]));
    }
    output
}

fn export_lastpass_csv(request: &ExportRequest) -> String {
    let mut output = csv_line(
        [
            "url", "username", "password", "totp", "extra", "name", "grouping", "fav",
        ]
        .map(str::to_owned),
    );
    for item in &request.items {
        let payload = payload_object(item);
        output.push_str(&csv_line([
            payload_strings(&payload, "urls")
                .first()
                .cloned()
                .unwrap_or_default(),
            payload_string(&payload, "username"),
            payload_string(&payload, "password"),
            payload_string(&payload, "totpUri"),
            payload_string(&payload, "notes"),
            payload_string(&payload, "title"),
            payload_strings(&payload, "tags").join(";"),
            if item.is_favorite {
                "1".to_owned()
            } else {
                "0".to_owned()
            },
        ]));
    }
    output
}

fn export_browser_csv(request: &ExportRequest) -> String {
    let mut output = csv_line(["name", "url", "username", "password", "note"].map(str::to_owned));
    for item in &request.items {
        let payload = payload_object(item);
        output.push_str(&csv_line([
            payload_string(&payload, "title"),
            payload_strings(&payload, "urls")
                .first()
                .cloned()
                .unwrap_or_default(),
            payload_string(&payload, "username"),
            payload_string(&payload, "password"),
            payload_string(&payload, "notes"),
        ]));
    }
    output
}

fn xml_escape(value: &str) -> String {
    escape(value).into_owned()
}

fn keepass_string(key: &str, value: &str, protect: bool) -> String {
    if value.is_empty() {
        return String::new();
    }
    format!(
        "<String><Key>{}</Key><Value{}>{}</Value></String>",
        xml_escape(key),
        if protect {
            " ProtectInMemory=\"True\""
        } else {
            ""
        },
        xml_escape(value)
    )
}

fn export_keepass_xml(request: &ExportRequest) -> String {
    let mut output =
        String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<KeePassFile><Root><Group><Name>SafeCode</Name>");
    for item in &request.items {
        let payload = payload_object(item);
        output.push_str("<Entry>");
        output.push_str(&keepass_string(
            "Title",
            &payload_string(&payload, "title"),
            false,
        ));
        output.push_str(&keepass_string(
            "UserName",
            &payload_string(&payload, "username"),
            false,
        ));
        output.push_str(&keepass_string(
            "Password",
            &payload_string(&payload, "password"),
            true,
        ));
        if let Some(url) = payload_strings(&payload, "urls").first() {
            output.push_str(&keepass_string("URL", url, false));
        }
        output.push_str(&keepass_string(
            "Notes",
            &payload_string(&payload, "notes"),
            false,
        ));
        output.push_str(&keepass_string(
            "otp",
            &payload_string(&payload, "totpUri"),
            true,
        ));
        output.push_str(&keepass_string(
            "Email",
            &payload_string(&payload, "email"),
            false,
        ));
        for (label, value, protected) in payload_custom_fields(&payload) {
            output.push_str(&keepass_string(&label, &value, protected));
        }
        for (key, value) in payload_extra_fields(&payload) {
            output.push_str(&keepass_string(&key, &value, false));
        }
        output.push_str("</Entry>");
    }
    output.push_str("</Group></Root></KeePassFile>");
    output
}

fn export_safeincloud_xml(request: &ExportRequest) -> String {
    let mut label_ids: Vec<(String, usize)> = Vec::new();
    for item in &request.items {
        for tag in payload_strings(&payload_object(item), "tags") {
            if !label_ids.iter().any(|(existing, _)| *existing == tag) {
                label_ids.push((tag, label_ids.len() + 1));
            }
        }
    }
    let mut output = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<database>");
    for (label, id) in &label_ids {
        output.push_str(&format!(
            "<label id=\"{id}\" name=\"{}\"/>",
            xml_escape(label)
        ));
    }
    for item in &request.items {
        let payload = payload_object(item);
        output.push_str(&format!(
            "<card title=\"{}\" uuid=\"{}\" time_stamp=\"{}\"{}>",
            xml_escape(&payload_string(&payload, "title")),
            xml_escape(&item.id),
            xml_escape(&item.updated_at),
            if item.is_favorite {
                " star=\"true\""
            } else {
                ""
            }
        ));
        let mut add_field = |name: &str, kind: &str, value: String| {
            if !value.is_empty() {
                output.push_str(&format!(
                    "<field name=\"{}\" type=\"{}\">{}</field>",
                    xml_escape(name),
                    xml_escape(kind),
                    xml_escape(&value)
                ));
            }
        };
        add_field("Login", "login", payload_string(&payload, "username"));
        add_field("Password", "password", payload_string(&payload, "password"));
        for url in payload_strings(&payload, "urls") {
            add_field("Website", "website", url);
        }
        add_field("Email", "email", payload_string(&payload, "email"));
        add_field("Phone", "phone", payload_string(&payload, "phone"));
        add_field(
            "One-time password",
            "one_time_password",
            payload_string(&payload, "totpUri"),
        );
        for (label, value, protected) in payload_custom_fields(&payload) {
            add_field(&label, if protected { "secret" } else { "text" }, value);
        }
        for (key, value) in payload_extra_fields(&payload) {
            add_field(&key, "text", value);
        }
        let notes = payload_string(&payload, "notes");
        if !notes.is_empty() {
            output.push_str(&format!("<notes>{}</notes>", xml_escape(&notes)));
        }
        for tag in payload_strings(&payload, "tags") {
            if let Some((_, id)) = label_ids.iter().find(|(label, _)| *label == tag) {
                output.push_str(&format!("<label_id>{id}</label_id>"));
            }
        }
        output.push_str("</card>");
    }
    output.push_str("</database>");
    output
}

pub fn export_source(source: u8, request_json: &[u8]) -> Result<Vec<u8>, GeneralImportError> {
    source_name(source).ok_or(GeneralImportError::InvalidSource)?;
    if request_json.len() > MAX_INPUT {
        return Err(GeneralImportError::Limit);
    }
    let request: ExportRequest =
        serde_json::from_slice(request_json).map_err(|_| GeneralImportError::InvalidFormat)?;
    let output = match source {
        0 => export_bitwarden_json(&request)?,
        1 => export_bitwarden_csv(&request),
        2 => export_one_password_csv(&request),
        3 => export_keepass_xml(&request),
        4 => export_lastpass_csv(&request),
        5 => export_browser_csv(&request),
        6 => export_safeincloud_xml(&request),
        7 => export_plaintext_json(&request)?,
        8 => export_plaintext_csv(&request),
        _ => return Err(GeneralImportError::InvalidSource),
    };
    Ok(output.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> ExportRequest {
        ExportRequest {
            exported_at: "2026-12-02T10:00:00.000Z".to_owned(),
            items: vec![ExportItem {
                id: "item-1".to_owned(),
                item_type: "websiteLogin".to_owned(),
                is_favorite: true,
                updated_at: "1764669600000".to_owned(),
                payload: json!({
                    "title": "GitHub Account",
                    "username": "octocat",
                    "password": "S3cur3!Password",
                    "urls": ["https://github.com"],
                    "email": "octocat@github.com",
                    "notes": "Primary developer login",
                    "totpUri": "otpauth://totp/GitHub:octocat?secret=jbswy3dpehpk3pxp",
                    "tags": ["Dev", "Work"],
                    "customFields": [{"label": "Recovery", "value": "123", "isProtected": true}],
                    "extraFields": {"Server": "github.com"},
                    "fieldLayout": [{"key": "login", "label": "账号"}],
                }),
            }],
        }
    }

    fn request_bytes() -> Vec<u8> {
        serde_json::to_vec(&sample_request()).unwrap()
    }

    #[test]
    fn parses_bitwarden_and_standard_csv_credentials() {
        let bitwarden = br#"{"items":[{"name":"GitHub","type":1,"favorite":true,"login":{"username":"octocat","password":"secret","uris":[{"uri":"https://github.com"}]}}]}"#;
        let output: Value = serde_json::from_slice(&parse_source(0, bitwarden).unwrap()).unwrap();
        assert_eq!(output[0]["payload"]["username"], "octocat");
        assert_eq!(output[0]["payload"]["urls"][0], "https://github.com");
        assert_eq!(output[0]["isFavorite"], true);

        let csv =
            b"name,url,username,password,notes\nExample,https://example.com,alice,p%%assword,note\n";
        let output: Value = serde_json::from_slice(&parse_source(5, csv).unwrap()).unwrap();
        assert_eq!(output[0]["payload"]["title"], "Example");
        assert_eq!(output[0]["payload"]["password"], "p%%assword");
    }

    #[test]
    fn parses_keepass_xml_and_blocks_external_entities() {
        let xml = br#"<KeePassFile><Root><Group><Entry><String><Key>Title</Key><Value>A &amp; B</Value></String><String><Key>UserName</Key><Value>alice</Value></String><String><Key>Password</Key><Value>secret</Value></String><String><Key>otp</Key><Value>otpauth://totp/x?secret=jbswy3dpehpk3pxp</Value></String></Entry></Group></Root></KeePassFile>"#;
        let output: Value = serde_json::from_slice(&parse_source(3, xml).unwrap()).unwrap();
        assert_eq!(output[0]["payload"]["title"], "A & B");
        assert_eq!(
            output[0]["payload"]["totpUri"],
            "otpauth://totp/x?secret=jbswy3dpehpk3pxp"
        );
        assert!(matches!(
            parse_source(3, b"<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///x'>]> <x/>"),
            Err(GeneralImportError::XxeBlocked)
        ));
    }

    #[test]
    fn all_export_formats_round_trip_credentials() {
        for source in 0..=8 {
            let exported = export_source(source, &request_bytes()).unwrap();
            assert!(!exported.is_empty(), "empty source {source}");
            let parsed = parse_source(source, &exported).unwrap();
            let output: Value = serde_json::from_slice(&parsed).unwrap();
            assert_eq!(
                output[0]["payload"]["title"], "GitHub Account",
                "source {source}"
            );
            assert_eq!(
                output[0]["payload"]["username"], "octocat",
                "source {source}"
            );
            assert_eq!(
                output[0]["payload"]["password"], "S3cur3!Password",
                "source {source}"
            );
            assert_eq!(
                output[0]["payload"]["urls"][0], "https://github.com",
                "source {source}"
            );
            assert_eq!(
                output[0]["payload"]["notes"], "Primary developer login",
                "source {source}"
            );
        }
    }
}
