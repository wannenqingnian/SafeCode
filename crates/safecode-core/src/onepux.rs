use base64::Engine;
use flate2::read::DeflateDecoder;
use serde::Serialize;
use serde_json::{Map, Value};
use std::{
    collections::{HashMap, HashSet},
    io::Read,
};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_DECOMPRESSED_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 65_535;
const MAX_ENTRY_NAME_BYTES: usize = 4096;
const MAX_ITEMS: usize = 100_000;
const MAX_FIELDS_PER_ITEM: usize = 10_000;
const MAX_TIMESTAMP_SECONDS: i64 = 253_402_300_799;

const ZIP_LOCAL_HEADER: u32 = 0x0403_4b50;
const ZIP_CENTRAL_HEADER: u32 = 0x0201_4b50;
const ZIP_END_OF_CENTRAL_DIRECTORY: u32 = 0x0605_4b50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnePuxError {
    Invalid,
    Limit,
    UnsafeArchive,
    MissingExport,
}

#[derive(Debug)]
struct ZipEntry {
    raw_name: Vec<u8>,
    canonical_name: String,
    flags: u16,
    method: u16,
    crc32: u32,
    compressed_size: usize,
    uncompressed_size: usize,
    local_offset: usize,
    is_directory: bool,
}

#[derive(Debug)]
struct ZipArchive<'a> {
    data: &'a [u8],
    central_offset: usize,
    entries: Vec<ZipEntry>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ArchiveOutput {
    vault_names: Vec<String>,
    items: Vec<ItemOutput>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ItemOutput {
    source_uuid: String,
    vault_name: String,
    item_type: u8,
    is_favorite: bool,
    created_at_seconds: Option<i64>,
    updated_at_seconds: Option<i64>,
    attachments: Vec<AttachmentOutput>,
    payload: PayloadOutput,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AttachmentOutput {
    file_name: String,
    mime_type: &'static str,
    bytes: String,
}

impl Drop for AttachmentOutput {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PayloadOutput {
    title: String,
    username: String,
    password: String,
    urls: Vec<String>,
    email: String,
    phone: String,
    notes: String,
    totp_uri: String,
    tags: Vec<String>,
    custom_fields: Vec<CustomFieldOutput>,
    password_history: Vec<PasswordHistoryOutput>,
    extra_fields: HashMap<String, String>,
    import_source_id: String,
}

impl Drop for PayloadOutput {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        self.email.zeroize();
        self.phone.zeroize();
        self.notes.zeroize();
        self.totp_uri.zeroize();
        self.import_source_id.zeroize();
        for value in &mut self.urls {
            value.zeroize();
        }
        for value in &mut self.tags {
            value.zeroize();
        }
        for field in &mut self.custom_fields {
            field.zeroize();
        }
        for history in &mut self.password_history {
            history.password.zeroize();
        }
        for (mut key, mut value) in std::mem::take(&mut self.extra_fields) {
            key.zeroize();
            value.zeroize();
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CustomFieldOutput {
    label: String,
    value: String,
    is_protected: bool,
    field_type: &'static str,
}

impl CustomFieldOutput {
    fn zeroize(&mut self) {
        self.label.zeroize();
        self.value.zeroize();
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PasswordHistoryOutput {
    password: String,
    changed_at_seconds: Option<i64>,
}

#[derive(Debug)]
struct StoredAttachment {
    file_name: String,
    relative_path: String,
    bytes: Zeroizing<Vec<u8>>,
}

struct AttachmentIndex {
    files: HashMap<String, StoredAttachment>,
    by_basename: HashMap<String, String>,
    by_document_id: HashMap<String, String>,
}

impl AttachmentIndex {
    fn resolve(&self, document_id: &str, raw_file_name: &str) -> Option<AttachmentOutput> {
        if document_id.is_empty()
            || document_id.contains(['/', '\\'])
            || document_id.contains("..")
            || document_id.chars().any(char::is_control)
        {
            return None;
        }
        let file_name = safe_basename(raw_file_name)?;
        let exact = format!("{document_id}__{file_name}");
        let relative = self
            .files
            .contains_key(&exact)
            .then_some(exact)
            .or_else(|| {
                self.by_basename
                    .get(&format!("{document_id}__{file_name}"))
                    .cloned()
            })
            .or_else(|| self.by_document_id.get(document_id).cloned())?;
        let attachment = self.files.get(&relative)?;
        if attachment.bytes.is_empty() {
            return None;
        }
        Some(AttachmentOutput {
            file_name: file_name.to_owned(),
            mime_type: guess_mime(file_name),
            bytes: base64::engine::general_purpose::STANDARD.encode(&*attachment.bytes),
        })
    }
}

pub fn parse_archive_json(input: &[u8]) -> Result<Vec<u8>, OnePuxError> {
    if input.len() > MAX_ARCHIVE_BYTES {
        return Err(OnePuxError::Limit);
    }
    let archive = ZipArchive::parse(input)?;
    let export = archive
        .entries
        .iter()
        .filter(|entry| {
            !entry.is_directory
                && (entry.canonical_name == "export.data"
                    || entry.canonical_name.ends_with("/export.data"))
        })
        .collect::<Vec<_>>();
    if export.len() != 1 {
        return Err(if export.is_empty() {
            OnePuxError::MissingExport
        } else {
            OnePuxError::UnsafeArchive
        });
    }
    let export_entry = export[0];
    let root_prefix = export_entry
        .canonical_name
        .strip_suffix("/export.data")
        .unwrap_or("")
        .to_owned();
    let files_prefix = if root_prefix.is_empty() {
        "files/".to_owned()
    } else {
        format!("{root_prefix}/files/")
    };

    let mut total_decompressed = export_entry.uncompressed_size;
    if total_decompressed > MAX_DECOMPRESSED_BYTES {
        return Err(OnePuxError::Limit);
    }
    let export_plaintext = archive.read_entry(export_entry)?;

    let mut attachments = Vec::new();
    for entry in &archive.entries {
        if entry.is_directory || !entry.canonical_name.starts_with(&files_prefix) {
            continue;
        }
        if entry.uncompressed_size > MAX_ATTACHMENT_BYTES {
            return Err(OnePuxError::Limit);
        }
        total_decompressed = total_decompressed
            .checked_add(entry.uncompressed_size)
            .ok_or(OnePuxError::Limit)?;
        if total_decompressed > MAX_DECOMPRESSED_BYTES {
            return Err(OnePuxError::Limit);
        }
        let relative_path = entry.canonical_name[files_prefix.len()..].to_owned();
        let file_name = safe_basename(&relative_path)
            .ok_or(OnePuxError::UnsafeArchive)?
            .to_owned();
        let bytes = archive.read_entry(entry)?;
        attachments.push(StoredAttachment {
            file_name,
            relative_path,
            bytes,
        });
    }

    let mut attachment_index = AttachmentIndex {
        files: HashMap::new(),
        by_basename: HashMap::new(),
        by_document_id: HashMap::new(),
    };
    for attachment in attachments {
        let file_name = attachment.file_name.clone();
        let relative_path = attachment.relative_path.clone();
        attachment_index
            .by_basename
            .entry(file_name.clone())
            .or_insert_with(|| relative_path.clone());
        if let Some((document_id, _)) = file_name.split_once("__") {
            attachment_index
                .by_document_id
                .entry(document_id.to_owned())
                .or_insert_with(|| relative_path.clone());
        }
        attachment_index.files.insert(relative_path, attachment);
    }

    let root: Value =
        serde_json::from_slice(&export_plaintext).map_err(|_| OnePuxError::Invalid)?;
    if !root.is_object() {
        return Err(OnePuxError::Invalid);
    }
    let output = map_export(&root, &attachment_index)?;
    serde_json::to_vec(&output).map_err(|_| OnePuxError::Invalid)
}

impl<'a> ZipArchive<'a> {
    fn parse(data: &'a [u8]) -> Result<Self, OnePuxError> {
        if data.len() < 22 {
            return Err(OnePuxError::Invalid);
        }
        let search_start = data.len().saturating_sub(22 + u16::MAX as usize);
        let mut eocd_offset = None;
        for offset in (search_start..=data.len() - 22).rev() {
            if read_u32(data, offset) != Some(ZIP_END_OF_CENTRAL_DIRECTORY) {
                continue;
            }
            let comment_len = read_u16(data, offset + 20).unwrap_or(0) as usize;
            if offset + 22 + comment_len == data.len() {
                eocd_offset = Some(offset);
                break;
            }
        }
        let eocd = eocd_offset.ok_or(OnePuxError::Invalid)?;
        if read_u16(data, eocd + 4) != Some(0)
            || read_u16(data, eocd + 6) != Some(0)
            || read_u16(data, eocd + 8) != read_u16(data, eocd + 10)
        {
            return Err(OnePuxError::UnsafeArchive);
        }
        let entry_count = read_u16(data, eocd + 10).ok_or(OnePuxError::Invalid)? as usize;
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(OnePuxError::Limit);
        }
        let central_size = read_u32(data, eocd + 12).ok_or(OnePuxError::Invalid)? as usize;
        let central_offset = read_u32(data, eocd + 16).ok_or(OnePuxError::Invalid)? as usize;
        let central_end = central_offset
            .checked_add(central_size)
            .ok_or(OnePuxError::Invalid)?;
        if central_end != eocd || central_offset > data.len() {
            return Err(OnePuxError::Invalid);
        }

        let mut entries = Vec::with_capacity(entry_count);
        let mut offset = central_offset;
        let mut names = HashSet::new();
        for _ in 0..entry_count {
            if read_u32(data, offset) != Some(ZIP_CENTRAL_HEADER) {
                return Err(OnePuxError::Invalid);
            }
            let made_by_os = read_u16(data, offset + 4).ok_or(OnePuxError::Invalid)? >> 8;
            let flags = read_u16(data, offset + 8).ok_or(OnePuxError::Invalid)?;
            let method = read_u16(data, offset + 10).ok_or(OnePuxError::Invalid)?;
            let crc32 = read_u32(data, offset + 16).ok_or(OnePuxError::Invalid)?;
            let compressed_size = read_u32(data, offset + 20).ok_or(OnePuxError::Invalid)? as usize;
            let uncompressed_size =
                read_u32(data, offset + 24).ok_or(OnePuxError::Invalid)? as usize;
            if compressed_size == u32::MAX as usize || uncompressed_size == u32::MAX as usize {
                return Err(OnePuxError::Invalid);
            }
            let name_len = read_u16(data, offset + 28).ok_or(OnePuxError::Invalid)? as usize;
            let extra_len = read_u16(data, offset + 30).ok_or(OnePuxError::Invalid)? as usize;
            let comment_len = read_u16(data, offset + 32).ok_or(OnePuxError::Invalid)? as usize;
            let disk_start = read_u16(data, offset + 34).ok_or(OnePuxError::Invalid)?;
            let external_attributes = read_u32(data, offset + 38).ok_or(OnePuxError::Invalid)?;
            if flags & (0x0001 | 0x0020 | 0x0040 | 0x2000) != 0 {
                return Err(OnePuxError::UnsafeArchive);
            }
            if !matches!(method, 0 | 8) {
                return Err(OnePuxError::UnsafeArchive);
            }
            if disk_start != 0 {
                return Err(OnePuxError::UnsafeArchive);
            }
            if made_by_os == 3 && external_attributes >> 16 & 0xf000 == 0xa000 {
                return Err(OnePuxError::UnsafeArchive);
            }
            if name_len == 0 || name_len > MAX_ENTRY_NAME_BYTES {
                return Err(OnePuxError::UnsafeArchive);
            }
            let name_start = offset.checked_add(46).ok_or(OnePuxError::Invalid)?;
            let name_end = name_start
                .checked_add(name_len)
                .ok_or(OnePuxError::Invalid)?;
            let next = name_end
                .checked_add(extra_len)
                .and_then(|value| value.checked_add(comment_len))
                .ok_or(OnePuxError::Invalid)?;
            if next > central_end {
                return Err(OnePuxError::Invalid);
            }
            let raw_name = data[name_start..name_end].to_vec();
            let name = std::str::from_utf8(&raw_name).map_err(|_| OnePuxError::UnsafeArchive)?;
            let canonical_name = normalize_zip_path(name)?;
            if !names.insert(canonical_name.clone()) {
                return Err(OnePuxError::UnsafeArchive);
            }
            let local_offset = read_u32(data, offset + 42).ok_or(OnePuxError::Invalid)? as usize;
            if local_offset >= central_offset {
                return Err(OnePuxError::UnsafeArchive);
            }
            if uncompressed_size > MAX_DECOMPRESSED_BYTES
                || (canonical_name.contains("files/") && uncompressed_size > MAX_ATTACHMENT_BYTES)
            {
                return Err(OnePuxError::Limit);
            }
            let is_directory = canonical_name.ends_with('/');
            if is_directory && uncompressed_size != 0 {
                return Err(OnePuxError::UnsafeArchive);
            }
            entries.push(ZipEntry {
                raw_name,
                canonical_name,
                flags,
                method,
                crc32,
                compressed_size,
                uncompressed_size,
                local_offset,
                is_directory,
            });
            offset = next;
        }
        if offset != central_end {
            return Err(OnePuxError::Invalid);
        }
        Ok(Self {
            data,
            central_offset,
            entries,
        })
    }

    fn read_entry(&self, entry: &ZipEntry) -> Result<Zeroizing<Vec<u8>>, OnePuxError> {
        let header_end = entry
            .local_offset
            .checked_add(30)
            .ok_or(OnePuxError::Invalid)?;
        if header_end > self.central_offset
            || read_u32(self.data, entry.local_offset) != Some(ZIP_LOCAL_HEADER)
        {
            return Err(OnePuxError::Invalid);
        }
        let local_flags =
            read_u16(self.data, entry.local_offset + 6).ok_or(OnePuxError::Invalid)?;
        let local_method =
            read_u16(self.data, entry.local_offset + 8).ok_or(OnePuxError::Invalid)?;
        if local_flags != entry.flags || local_method != entry.method {
            return Err(OnePuxError::UnsafeArchive);
        }
        let local_name_len =
            read_u16(self.data, entry.local_offset + 26).ok_or(OnePuxError::Invalid)? as usize;
        let local_extra_len =
            read_u16(self.data, entry.local_offset + 28).ok_or(OnePuxError::Invalid)? as usize;
        let local_name_start = entry.local_offset + 30;
        let local_name_end = local_name_start
            .checked_add(local_name_len)
            .ok_or(OnePuxError::Invalid)?;
        if local_name_end > self.central_offset
            || self.data[local_name_start..local_name_end] != entry.raw_name
        {
            return Err(OnePuxError::Invalid);
        }
        let data_start = local_name_end
            .checked_add(local_extra_len)
            .ok_or(OnePuxError::Invalid)?;
        let data_end = data_start
            .checked_add(entry.compressed_size)
            .ok_or(OnePuxError::Invalid)?;
        if data_end > self.central_offset {
            return Err(OnePuxError::Invalid);
        }
        let compressed = &self.data[data_start..data_end];
        let output = match entry.method {
            0 => {
                if entry.compressed_size != entry.uncompressed_size {
                    return Err(OnePuxError::Invalid);
                }
                Zeroizing::new(compressed.to_vec())
            }
            8 => {
                let mut output = Zeroizing::new(Vec::with_capacity(entry.uncompressed_size));
                let decoder = DeflateDecoder::new(compressed);
                let mut limited = decoder.take(entry.uncompressed_size as u64 + 1);
                limited
                    .read_to_end(&mut *output)
                    .map_err(|_| OnePuxError::Invalid)?;
                output
            }
            _ => return Err(OnePuxError::UnsafeArchive),
        };
        if output.len() != entry.uncompressed_size || crc32(&output) != entry.crc32 {
            return Err(OnePuxError::Invalid);
        }
        Ok(output)
    }
}

fn map_export(root: &Value, attachments: &AttachmentIndex) -> Result<ArchiveOutput, OnePuxError> {
    let mut vault_names = Vec::new();
    let mut items = Vec::new();
    let accounts = root
        .get("accounts")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    for account in accounts {
        let Some(account) = account.as_object() else {
            continue;
        };
        let vaults = account
            .get("vaults")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for vault in vaults {
            let Some(vault) = vault.as_object() else {
                continue;
            };
            let vault_name = vault
                .get("attrs")
                .and_then(Value::as_object)
                .and_then(|attrs| attrs.get("name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .unwrap_or("1Password")
                .to_owned();
            if !vault_names.contains(&vault_name) {
                vault_names.push(vault_name.clone());
            }
            let raw_items = vault
                .get("items")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            for raw_item in raw_items {
                let Some(raw_item) = raw_item.as_object() else {
                    continue;
                };
                let state = raw_item
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("active")
                    .to_ascii_lowercase();
                if matches!(state.as_str(), "archived" | "trashed") {
                    continue;
                }
                if items.len() >= MAX_ITEMS {
                    return Err(OnePuxError::Limit);
                }
                items.push(map_item(raw_item, &vault_name, attachments)?);
            }
        }
    }
    Ok(ArchiveOutput { vault_names, items })
}

fn map_item(
    raw: &Map<String, Value>,
    vault_name: &str,
    attachments: &AttachmentIndex,
) -> Result<ItemOutput, OnePuxError> {
    let source_uuid = string_field(raw, "uuid").trim().to_owned();
    let category_uuid = string_field(raw, "categoryUuid").trim();
    let category_uuid = if category_uuid.is_empty() {
        "001"
    } else {
        category_uuid
    };
    let created_at_seconds = timestamp(raw.get("createdAt"));
    let updated_at_seconds = timestamp(raw.get("updatedAt")).or(created_at_seconds);
    let overview = raw.get("overview").and_then(Value::as_object);
    let details = raw.get("details").and_then(Value::as_object);
    let title = overview
        .and_then(|value| value.get("title"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("1Password 条目")
        .to_owned();

    let mut urls = Vec::new();
    if let Some(primary) = overview
        .and_then(|value| value.get("url"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        urls.push(primary.to_owned());
    }
    for extra in object_array(overview.and_then(|value| value.get("urls"))) {
        if let Some(url) = extra
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            if !urls.iter().any(|existing| existing == url) {
                urls.push(url.to_owned());
            }
        }
    }
    let tags = overview
        .and_then(|value| value.get("tags"))
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let mut username = String::new();
    let mut password = String::new();
    let mut email = String::new();
    let mut phone = String::new();
    let mut totp_uri = String::new();
    let notes = details
        .and_then(|value| value.get("notesPlain"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_owned();
    let mut extra_fields = HashMap::new();
    let mut custom_fields = Vec::new();
    let mut item_attachments = Vec::new();
    let mut password_history = Vec::new();

    for field in object_array(details.and_then(|value| value.get("loginFields"))) {
        if custom_fields.len() + password_history.len() >= MAX_FIELDS_PER_ITEM {
            return Err(OnePuxError::Limit);
        }
        let designation = string_field(field, "designation").to_ascii_lowercase();
        let field_type = string_field(field, "fieldType").to_ascii_uppercase();
        let value = string_field(field, "value");
        if value.is_empty() {
            continue;
        }
        if designation == "username" && username.is_empty() {
            username = value.to_owned();
        } else if designation == "password" && password.is_empty() {
            password = value.to_owned();
        } else if field_type == "E" && email.is_empty() {
            email = value.to_owned();
        } else {
            let label = field_label(field, "字段");
            custom_fields.push(CustomFieldOutput {
                label,
                value: value.to_owned(),
                is_protected: field_type == "P",
                field_type: if field_type == "P" {
                    "password"
                } else {
                    "text"
                },
            });
        }
    }

    for history in object_array(details.and_then(|value| value.get("passwordHistory"))) {
        if custom_fields.len() + password_history.len() >= MAX_FIELDS_PER_ITEM {
            return Err(OnePuxError::Limit);
        }
        let value = string_field(history, "value");
        if value.is_empty() {
            continue;
        }
        password_history.push(PasswordHistoryOutput {
            password: value.to_owned(),
            changed_at_seconds: timestamp(history.get("time")).or(updated_at_seconds),
        });
    }

    if let Some(document) = details
        .and_then(|value| value.get("documentAttributes"))
        .and_then(Value::as_object)
    {
        if let Some(attachment) = resolve_attachment(document, attachments) {
            item_attachments.push(attachment);
        }
    }

    for section in object_array(details.and_then(|value| value.get("sections"))) {
        for field in object_array(section.get("fields")) {
            if custom_fields.len() + password_history.len() >= MAX_FIELDS_PER_ITEM {
                return Err(OnePuxError::Limit);
            }
            let title = string_field(field, "title").trim();
            let id = string_field(field, "id").to_ascii_lowercase();
            let lower_title = title.to_lowercase();
            let Some(value) = field.get("value").and_then(Value::as_object) else {
                continue;
            };
            if let Some(value) = object_string(value, "totp") {
                totp_uri = value.to_owned();
                continue;
            }
            if let Some(file) = value.get("file").and_then(Value::as_object) {
                if item_attachments.len() + custom_fields.len() < MAX_FIELDS_PER_ITEM {
                    if let Some(attachment) = resolve_attachment(file, attachments) {
                        item_attachments.push(attachment);
                    }
                }
                continue;
            }
            let field_value = extract_field_value(value);
            if field_value.is_empty() {
                continue;
            }
            let protected = value.contains_key("concealed");
            if category_uuid == "002" {
                if id == "cardholder" || lower_title.contains("cardholder") {
                    extra_fields.insert("cardholder".to_owned(), field_value);
                } else if id == "ccnum" || value.contains_key("creditCardNumber") {
                    extra_fields.insert("cardNumber".to_owned(), field_value);
                } else if id == "expiry" || value.contains_key("monthYear") {
                    extra_fields.insert("expiry".to_owned(), format_month_year(&field_value));
                } else if id == "cvv"
                    || lower_title.contains("verification")
                    || lower_title.contains("cvv")
                {
                    extra_fields.insert("cvv".to_owned(), field_value);
                } else if id == "pin" {
                    extra_fields.insert("pin".to_owned(), field_value);
                } else if id == "bank" || lower_title.contains("bank") {
                    extra_fields.insert("bankName".to_owned(), field_value);
                } else {
                    custom_fields.push(CustomFieldOutput {
                        label: field_display_label(title, &id),
                        value: field_value,
                        is_protected: protected,
                        field_type: if protected { "password" } else { "text" },
                    });
                }
            } else if category_uuid == "004" {
                if id == "firstname" || id == "lastname" || lower_title == "name" {
                    let prior = extra_fields.remove("fullName").unwrap_or_default();
                    let joined = if prior.is_empty() {
                        field_value
                    } else {
                        format!("{prior} {field_value}")
                    };
                    extra_fields.insert("fullName".to_owned(), joined);
                } else if id == "email" || value.contains_key("email") {
                    if email.is_empty() {
                        email = field_value;
                    }
                } else if id == "defphone" || value.contains_key("phone") {
                    if phone.is_empty() {
                        phone = field_value;
                    }
                } else if id == "address" || value.contains_key("address") {
                    extra_fields.insert("address".to_owned(), field_value);
                } else if id == "birthdate" {
                    extra_fields.insert("birthDate".to_owned(), field_value);
                } else {
                    custom_fields.push(CustomFieldOutput {
                        label: field_display_label(title, &id),
                        value: field_value,
                        is_protected: protected,
                        field_type: if protected { "password" } else { "text" },
                    });
                }
            } else if protected && password.is_empty() && lower_title.contains("password") {
                password = field_value;
            } else {
                custom_fields.push(CustomFieldOutput {
                    label: field_display_label(title, &id),
                    value: field_value,
                    is_protected: protected,
                    field_type: if protected { "password" } else { "text" },
                });
            }
        }
    }

    let item_type = map_category(category_uuid, !item_attachments.is_empty());
    let import_source_id = if source_uuid.is_empty() {
        String::new()
    } else {
        format!("1pux:{source_uuid}")
    };
    Ok(ItemOutput {
        source_uuid,
        vault_name: vault_name.to_owned(),
        item_type,
        is_favorite: raw.get("favIndex").and_then(integer).unwrap_or(0) > 0,
        created_at_seconds,
        updated_at_seconds,
        attachments: item_attachments,
        payload: PayloadOutput {
            title,
            username,
            password,
            urls,
            email,
            phone,
            notes,
            totp_uri,
            tags,
            custom_fields,
            password_history,
            extra_fields,
            import_source_id,
        },
    })
}

fn resolve_attachment(
    metadata: &Map<String, Value>,
    attachments: &AttachmentIndex,
) -> Option<AttachmentOutput> {
    let document_id = metadata
        .get("documentId")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let file_name = metadata
        .get("fileName")
        .and_then(Value::as_str)
        .unwrap_or("attachment.bin");
    attachments.resolve(document_id, file_name)
}

fn extract_field_value(value: &Map<String, Value>) -> String {
    for key in [
        "string",
        "concealed",
        "creditCardNumber",
        "creditCardType",
        "phone",
        "url",
        "reference",
    ] {
        if let Some(value) = value
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            return value.to_owned();
        }
    }
    if let Some(email) = value
        .get("email")
        .and_then(Value::as_object)
        .and_then(|email| email.get("email_address"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return email.to_owned();
    }
    if let Some(month_year) = value.get("monthYear").and_then(integer) {
        return month_year.to_string();
    }
    if let Some(seconds) = timestamp(value.get("date")) {
        return format_unix_date(seconds);
    }
    if let Some(address) = value.get("address").and_then(Value::as_object) {
        return ["street", "city", "state", "zip", "country"]
            .iter()
            .filter_map(|key| address.get(*key).and_then(Value::as_str))
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
    }
    String::new()
}

fn map_category(category_uuid: &str, has_attachments: bool) -> u8 {
    match category_uuid {
        "001" | "005" => 0,
        "002" => 2,
        "003" => 4,
        "004" => 3,
        "006" => {
            if has_attachments {
                11
            } else {
                4
            }
        }
        "100" => 8,
        "102" => 9,
        "109" => 5,
        "112" => 7,
        "114" => 6,
        _ => 0,
    }
}

fn normalize_zip_path(name: &str) -> Result<String, OnePuxError> {
    if name.is_empty() || name.starts_with(['/', '\\']) || name.chars().any(char::is_control) {
        return Err(OnePuxError::UnsafeArchive);
    }
    let normalized = name.replace('\\', "/");
    let without_trailing = normalized.strip_suffix('/').unwrap_or(&normalized);
    if without_trailing.is_empty()
        || without_trailing.split('/').any(|segment| {
            segment.is_empty() || matches!(segment, "." | "..") || segment.contains(':')
        })
    {
        return Err(OnePuxError::UnsafeArchive);
    }
    if without_trailing.as_bytes().get(1) == Some(&b':') || without_trailing.contains('\0') {
        return Err(OnePuxError::UnsafeArchive);
    }
    Ok(normalized)
}

fn safe_basename(value: &str) -> Option<&str> {
    let value = value.trim();
    if value.is_empty()
        || value.contains("..")
        || value.chars().any(char::is_control)
        || value
            .chars()
            .any(|character| matches!(character, '/' | '\\' | ':'))
    {
        return None;
    }
    Some(value)
}

fn field_label(field: &Map<String, Value>, default: &str) -> String {
    field
        .get("name")
        .or_else(|| field.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(default)
        .to_owned()
}

fn field_display_label(title: &str, id: &str) -> String {
    if !title.is_empty() {
        title.to_owned()
    } else if !id.is_empty() {
        id.to_owned()
    } else {
        "自定义字段".to_owned()
    }
}

fn object_array(value: Option<&Value>) -> impl Iterator<Item = &Map<String, Value>> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
}

fn string_field<'a>(value: &'a Map<String, Value>, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn object_string<'a>(value: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn integer(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|value| i64::try_from(value).ok()))
}

fn timestamp(value: Option<&Value>) -> Option<i64> {
    value
        .and_then(integer)
        .filter(|value| (1..=MAX_TIMESTAMP_SECONDS).contains(value))
}

fn format_month_year(raw: &str) -> String {
    let digits = raw.chars().filter(char::is_ascii_digit).collect::<String>();
    if digits.len() == 6 {
        format!("{}/{}", &digits[4..6], &digits[2..4])
    } else {
        raw.to_owned()
    }
}

fn format_unix_date(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

fn guess_mime(file_name: &str) -> &'static str {
    let extension = file_name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .unwrap_or_default();
    match extension.as_str() {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "txt" => "text/plain",
        "json" => "application/json",
        "pem" | "key" => "application/x-pem-file",
        _ => "application/octet-stream",
    }
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    data.get(offset..offset + 2)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u16::from_le_bytes)
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    data.get(offset..offset + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Write;

    struct TestZipFile {
        name: &'static str,
        bytes: Vec<u8>,
        deflate: bool,
    }

    fn make_zip(files: Vec<TestZipFile>, declared_size: Option<(usize, usize)>) -> Vec<u8> {
        let mut archive = Vec::new();
        let mut central = Vec::new();
        for (index, file) in files.iter().enumerate() {
            let local_offset = archive.len() as u32;
            let stored = if file.deflate {
                let mut encoder =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(&file.bytes).unwrap();
                encoder.finish().unwrap()
            } else {
                file.bytes.clone()
            };
            let (compressed_size, uncompressed_size) = if index == 0 {
                declared_size.unwrap_or((stored.len(), file.bytes.len()))
            } else {
                (stored.len(), file.bytes.len())
            };
            let crc = crc32(&file.bytes);
            archive.extend_from_slice(&ZIP_LOCAL_HEADER.to_le_bytes());
            archive.extend_from_slice(&20u16.to_le_bytes());
            archive.extend_from_slice(&0x0800u16.to_le_bytes());
            archive.extend_from_slice(&(if file.deflate { 8u16 } else { 0 }).to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&crc.to_le_bytes());
            archive.extend_from_slice(&(compressed_size as u32).to_le_bytes());
            archive.extend_from_slice(&(uncompressed_size as u32).to_le_bytes());
            archive.extend_from_slice(&(file.name.len() as u16).to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(file.name.as_bytes());
            archive.extend_from_slice(&stored);

            central.extend_from_slice(&ZIP_CENTRAL_HEADER.to_le_bytes());
            central.extend_from_slice(&0x031eu16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0x0800u16.to_le_bytes());
            central.extend_from_slice(&(if file.deflate { 8u16 } else { 0 }).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(compressed_size as u32).to_le_bytes());
            central.extend_from_slice(&(uncompressed_size as u32).to_le_bytes());
            central.extend_from_slice(&(file.name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(file.name.as_bytes());
        }
        let central_offset = archive.len() as u32;
        archive.extend_from_slice(&central);
        archive.extend_from_slice(&ZIP_END_OF_CENTRAL_DIRECTORY.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&(files.len() as u16).to_le_bytes());
        archive.extend_from_slice(&(files.len() as u16).to_le_bytes());
        archive.extend_from_slice(&(central.len() as u32).to_le_bytes());
        archive.extend_from_slice(&central_offset.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive
    }

    fn export_json() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "accounts": [{
                "vaults": [{
                    "attrs": {"name": "Work Vault"},
                    "items": [{
                        "uuid": "login-1",
                        "favIndex": 1,
                        "createdAt": 1_700_000_000,
                        "updatedAt": 1_700_000_500,
                        "categoryUuid": "001",
                        "overview": {
                            "title": "GitHub",
                            "url": "https://github.example.com",
                            "tags": ["Dev"]
                        },
                        "details": {
                            "loginFields": [
                                {"designation": "username", "value": "alice"},
                                {"designation": "password", "value": "secret"}
                            ],
                            "passwordHistory": [
                                {"value": "older", "time": 1_690_000_000}
                            ],
                            "sections": [{
                                "fields": [
                                    {"title": "one-time password", "value": {"totp": "otpauth://totp/x"}},
                                    {"title": "certificate", "value": {"file": {
                                        "documentId": "doc-1",
                                        "fileName": "cert.pem"
                                    }}}
                                ]
                            }]
                        }
                    }]
                }]
            }]
        }))
        .unwrap()
    }

    #[test]
    fn parses_stored_and_deflated_archives() {
        for deflate in [false, true] {
            let zip = make_zip(
                vec![
                    TestZipFile {
                        name: "export.data",
                        bytes: export_json(),
                        deflate,
                    },
                    TestZipFile {
                        name: "files/doc-1__cert.pem",
                        bytes: b"certificate".to_vec(),
                        deflate,
                    },
                ],
                None,
            );
            let parsed: Value = serde_json::from_slice(&parse_archive_json(&zip).unwrap()).unwrap();
            assert_eq!(parsed["vaultNames"][0], "Work Vault");
            assert_eq!(parsed["items"][0]["payload"]["password"], "secret");
            assert_eq!(
                parsed["items"][0]["payload"]["passwordHistory"][0]["password"],
                "older"
            );
            assert_eq!(parsed["items"][0]["attachments"][0]["fileName"], "cert.pem");
            assert_eq!(
                base64::engine::general_purpose::STANDARD
                    .decode(
                        parsed["items"][0]["attachments"][0]["bytes"]
                            .as_str()
                            .unwrap()
                    )
                    .unwrap(),
                b"certificate"
            );
        }
    }

    #[test]
    fn rejects_traversal_duplicates_missing_export_and_limits() {
        let traversal = make_zip(
            vec![
                TestZipFile {
                    name: "export.data",
                    bytes: export_json(),
                    deflate: false,
                },
                TestZipFile {
                    name: "files/../secret",
                    bytes: Vec::new(),
                    deflate: false,
                },
            ],
            None,
        );
        assert_eq!(
            parse_archive_json(&traversal),
            Err(OnePuxError::UnsafeArchive)
        );

        let duplicate = make_zip(
            vec![
                TestZipFile {
                    name: "export.data",
                    bytes: export_json(),
                    deflate: false,
                },
                TestZipFile {
                    name: "files/a__same",
                    bytes: b"one".to_vec(),
                    deflate: false,
                },
                TestZipFile {
                    name: "files/a__same",
                    bytes: b"two".to_vec(),
                    deflate: false,
                },
            ],
            None,
        );
        assert_eq!(
            parse_archive_json(&duplicate),
            Err(OnePuxError::UnsafeArchive)
        );

        let missing = make_zip(
            vec![TestZipFile {
                name: "other.data",
                bytes: b"{}".to_vec(),
                deflate: false,
            }],
            None,
        );
        assert_eq!(
            parse_archive_json(&missing),
            Err(OnePuxError::MissingExport)
        );

        let oversized = make_zip(
            vec![
                TestZipFile {
                    name: "export.data",
                    bytes: export_json(),
                    deflate: false,
                },
                TestZipFile {
                    name: "files/doc__huge",
                    bytes: Vec::new(),
                    deflate: false,
                },
            ],
            None,
        );
        let mut oversized = oversized;
        let eocd = oversized.len() - 22;
        let central_offset = read_u32(&oversized, eocd + 16).unwrap() as usize;
        let first_central_len = 46 + "export.data".len();
        let second = central_offset + first_central_len;
        oversized[second + 24..second + 28]
            .copy_from_slice(&((MAX_ATTACHMENT_BYTES + 1) as u32).to_le_bytes());
        assert_eq!(parse_archive_json(&oversized), Err(OnePuxError::Limit));
    }
}
