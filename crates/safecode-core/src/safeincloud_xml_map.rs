use super::{item_type, trim_field, xml_tree, Child, Element, ParseError};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use zeroize::{Zeroize, Zeroizing};

const MAX_ATTACHMENT: usize = 50 * 1024 * 1024;

impl Element {
    fn attr(&self, name: &str) -> Option<&str> {
        self.1
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn children(&self) -> impl Iterator<Item = &Element> {
        self.2.iter().filter_map(|child| match child {
            Child::Element(node) => Some(node),
            Child::Text(_) => None,
        })
    }

    fn named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> {
        self.children().filter(move |node| node.0 == name)
    }

    fn collect_named<'a>(&'a self, name: &str, output: &mut Vec<&'a Element>) {
        if self.0 == name {
            output.push(self);
        }
        for child in self.children() {
            child.collect_named(name, output);
        }
    }

    fn text(&self) -> String {
        fn append(node: &Element, text: &mut String) {
            for child in &node.2 {
                match child {
                    Child::Element(node) => append(node, text),
                    Child::Text(value) => text.push_str(value),
                }
            }
        }
        let mut text = String::new();
        append(self, &mut text);
        text
    }
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Card<'a> {
    source_uuid: Option<&'a str>,
    title: String,
    username: String,
    password: String,
    email: String,
    phone: String,
    notes: String,
    totp_uri: String,
    urls: Vec<String>,
    tags: Vec<String>,
    extra_fields: Vec<(String, String)>,
    unmapped_field_names: Vec<String>,
    item_type: u8,
    is_favorite: bool,
    is_deleted: bool,
    is_template: bool,
    color_hex: Option<String>,
    icon_name: Option<&'a str>,
    created: Option<&'a str>,
    updated: Option<&'a str>,
    custom_fields: Vec<CustomField>,
    password_history: Vec<History<'a>>,
    attachments: Vec<Attachment>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CustomField {
    label: String,
    value: String,
    is_protected: bool,
}

#[derive(Serialize)]
struct History<'a> {
    password: String,
    date: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Attachment {
    file_name: String,
    mime_type: &'static str,
    base64: String,
}

impl Drop for Card<'_> {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        self.email.zeroize();
        self.phone.zeroize();
        self.notes.zeroize();
        self.totp_uri.zeroize();
        self.urls.zeroize();
        for (_, value) in &mut self.extra_fields {
            value.zeroize();
        }
        for field in &mut self.custom_fields {
            field.value.zeroize();
        }
        for field in &mut self.password_history {
            field.password.zeroize();
        }
        for attachment in &mut self.attachments {
            attachment.base64.zeroize();
        }
    }
}

#[derive(Serialize)]
struct Export<'a> {
    cards: Vec<Card<'a>>,
    labels: Vec<(&'a str, String)>,
    warnings: Vec<String>,
}

/// Maps a SafeInCloud XML export to cards. The caller assigns missing IDs and dates.
pub fn map_xml(input: &[u8]) -> Result<Vec<u8>, ParseError> {
    let root = xml_tree(input)?;
    let mut nodes = Vec::new();
    root.collect_named("label", &mut nodes);
    let mut export = Export {
        cards: Vec::new(),
        labels: Vec::new(),
        warnings: Vec::new(),
    };
    let mut label_indexes = HashMap::new();
    for label in nodes.drain(..) {
        let id = label.attr("id").unwrap_or_default();
        let name = match label.attr("name") {
            Some(name) => resolve(name),
            None => resolve(trim_field(&label.text())),
        };
        if !id.is_empty() && !name.is_empty() {
            let next = export.labels.len();
            let index = *label_indexes.entry(id).or_insert(next);
            if index == next {
                export.labels.push((id, name));
            } else {
                export.labels[index].1 = name;
            }
        }
    }
    root.collect_named("card", &mut nodes);
    for node in nodes {
        export.cards.push(map_card(
            node,
            &label_indexes,
            &export.labels,
            &mut export.warnings,
        )?);
    }
    serde_json::to_vec(&export).map_err(|_| ParseError::InvalidFormat)
}

fn map_card<'a>(
    node: &'a Element,
    label_indexes: &HashMap<&str, usize>,
    labels: &[(&str, String)],
    warnings: &mut Vec<String>,
) -> Result<Card<'a>, ParseError> {
    let mut card = Card::default();
    card.source_uuid = node.attr("uuid").or_else(|| node.attr("id"));
    card.title = resolve(node.attr("title").map(trim_field).unwrap_or("未命名卡片"));
    card.is_favorite = node.attr("star") == Some("true");
    card.is_deleted = node.attr("deleted") == Some("true");
    card.is_template = node.attr("template") == Some("true");
    card.color_hex = node.attr("color").and_then(color);
    card.icon_name = node.attr("symbol");
    card.created = node
        .attr("created")
        .or_else(|| node.attr("prev_time_stamp"));
    card.updated = node.attr("time_stamp").or_else(|| node.attr("modified"));
    let mut seen_tags = HashSet::new();
    let tags = node
        .named("label_id")
        .filter_map(|child| {
            label_indexes
                .get(trim_field(&child.text()))
                .map(|&index| labels[index].1.clone())
        })
        .chain(
            node.named("folder")
                .map(|child| trim_field(&child.text()).to_owned()),
        );
    for tag in tags {
        if !tag.is_empty() && seen_tags.insert(tag.clone()) {
            card.tags.push(tag);
        }
    }
    for note in node.named("notes") {
        append_note(&mut card.notes, &note.text());
    }
    let mut extra_indexes = HashMap::new();
    for field in node.named("field") {
        map_field(&mut card, field, &mut extra_indexes);
    }

    for revision in node
        .named("history")
        .flat_map(|history| history.named("revision"))
    {
        for field in revision.named("field") {
            if field.attr("type") == Some("password")
                || field
                    .attr("name")
                    .is_some_and(|name| name.eq_ignore_ascii_case("password"))
            {
                let password = field.text();
                if !password.is_empty() {
                    card.password_history.push(History {
                        password,
                        date: revision.attr("date"),
                    });
                }
            }
        }
    }
    for kind in ["file", "image"] {
        for child in node.named(kind) {
            map_attachment(&mut card, child, kind == "image", warnings)?;
        }
    }
    card.item_type = item_type(
        &card.title,
        !card.urls.is_empty(),
        &card.password,
        &card.totp_uri,
        &card.notes,
        !card.attachments.is_empty(),
    );
    Ok(card)
}

fn append_note(notes: &mut String, text: &str) {
    if text.is_empty() {
        return;
    }
    if !notes.is_empty() {
        notes.push('\n');
    }
    notes.push_str(text);
}

fn map_field(card: &mut Card<'_>, field: &Element, extra_indexes: &mut HashMap<String, usize>) {
    let name = resolve(trim_field(
        field
            .attr("name")
            .or_else(|| field.attr("label"))
            .unwrap_or(""),
    ));
    let kind = trim_field(field.attr("type").unwrap_or("text")).to_lowercase();
    let mut value = field.text();
    if value.is_empty() {
        return;
    }
    let lower = name.to_lowercase();
    let store_first = |current: &mut String,
                       fields: &mut Vec<CustomField>,
                       default: &str,
                       value: String,
                       trim: bool,
                       protected: bool| {
        if current.is_empty() {
            *current = if trim {
                trim_field(&value).to_owned()
            } else {
                value
            };
        } else {
            fields.push(CustomField {
                label: if name.is_empty() {
                    default.to_owned()
                } else {
                    name.clone()
                },
                value,
                is_protected: protected,
            });
        }
    };
    if kind == "login" || matches!(lower.as_str(), "login" | "username" | "user name") {
        store_first(
            &mut card.username,
            &mut card.custom_fields,
            "登录名",
            value,
            false,
            false,
        );
    } else if kind == "password" || lower == "password" {
        store_first(
            &mut card.password,
            &mut card.custom_fields,
            "密码",
            value,
            false,
            true,
        );
    } else if matches!(kind.as_str(), "website" | "url") || lower == "website" {
        card.urls.push(trim_field(&value).to_owned());
    } else if kind == "email" || lower == "email" {
        store_first(
            &mut card.email,
            &mut card.custom_fields,
            "邮箱",
            value,
            true,
            false,
        );
    } else if kind == "phone" || lower == "phone" {
        store_first(
            &mut card.phone,
            &mut card.custom_fields,
            "电话",
            value,
            true,
            false,
        );
    } else if matches!(kind.as_str(), "one_time_password" | "otp")
        || matches!(lower.as_str(), "otp" | "one-time password")
    {
        card.totp_uri = trim_field(&value).to_owned();
    } else if matches!(kind.as_str(), "note" | "notes") {
        append_note(&mut card.notes, &value);
    } else if matches!(
        kind.as_str(),
        "pin" | "secret" | "text" | "number" | "date" | "expiry" | "weblogin"
    ) {
        let is_protected = matches!(kind.as_str(), "pin" | "secret");
        let label = if !name.is_empty() {
            name
        } else if is_protected {
            kind.to_uppercase()
        } else if kind == "expiry" {
            "有效期".into()
        } else {
            "字段".into()
        };
        card.custom_fields.push(CustomField {
            label,
            value,
            is_protected,
        });
    } else {
        let key = if name.is_empty() {
            format!("sic_{kind}")
        } else {
            format!("{name} ({kind})")
        };
        card.unmapped_field_names
            .push(format!("{} -> {key}", card.title));
        if let Some(&index) = extra_indexes.get(&key) {
            std::mem::swap(&mut card.extra_fields[index].1, &mut value);
            value.zeroize();
        } else {
            extra_indexes.insert(key.clone(), card.extra_fields.len());
            card.extra_fields.push((key, value));
        }
    }
}

fn map_attachment(
    card: &mut Card<'_>,
    node: &Element,
    image: bool,
    warnings: &mut Vec<String>,
) -> Result<(), ParseError> {
    let raw_name = node
        .attr("name")
        .unwrap_or(if image { "image.png" } else { "attachment.bin" });
    let base = raw_name.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = base
        .chars()
        .filter(|&ch| ch > '\x1f' && ch != '\x7f')
        .collect();
    let cleaned = cleaned.replace("..", "_");
    let name = trim_field(&cleaned);
    let name = if name.is_empty() {
        "attachment.bin"
    } else {
        name
    };
    let text = Zeroizing::new(node.named("data").next().unwrap_or(node).text());
    let mut bytes = text
        .chars()
        .filter(|&ch| !(ch.is_whitespace() && ch != '\u{0085}' || ch == '\u{feff}'))
        .map(|ch| u8::try_from(ch).unwrap_or(0xff));
    let mut normalized = Zeroizing::new(Vec::new());
    while let Some(mut ch) = bytes.next() {
        if ch == b'%' {
            let hex = |c: u8| char::from(c).to_digit(16).map(|d| d as u8);
            let Some(hi) = bytes.next().and_then(hex) else {
                normalized.push(b'%');
                break;
            };
            let Some(lo) = bytes.next().and_then(hex) else {
                normalized.push(b'%');
                break;
            };
            ch = hi * 16 + lo;
            if ch != b'=' {
                normalized.push(b'%');
                break;
            }
        }
        normalized.push(match ch {
            b'-' => b'+',
            b'_' => b'/',
            _ => ch,
        });
    }
    if normalized.is_empty() {
        return Ok(());
    }
    if normalized.len() > MAX_ATTACHMENT.div_ceil(3) * 4 {
        return Err(ParseError::AttachmentTooLarge);
    }
    let decoded = match STANDARD.decode(&*normalized) {
        Ok(value) => Zeroizing::new(value),
        Err(_) => {
            warnings.push(format!(
                "卡片 \"{}\" 的附件 \"{name}\" Base64 解码失败",
                card.title
            ));
            return Ok(());
        }
    };
    if decoded.len() > MAX_ATTACHMENT {
        return Err(ParseError::AttachmentTooLarge);
    }
    card.attachments.push(Attachment {
        file_name: name.to_owned(),
        mime_type: if image {
            "image/png"
        } else {
            "application/octet-stream"
        },
        base64: STANDARD.encode(&*decoded),
    });
    Ok(())
}

fn color(raw: &str) -> Option<String> {
    let lower = trim_field(raw).to_lowercase();
    let named = match lower.as_str() {
        "blue" => "#2563EB",
        "green" => "#16A34A",
        "purple" => "#7C3AED",
        "yellow" => "#CA8A04",
        "orange" => "#EA580C",
        "red" => "#DC2626",
        "gray" | "grey" => "#475569",
        "teal" => "#0D9488",
        _ => {
            return if lower.starts_with('#') {
                Some(lower)
            } else if lower.starts_with("0x") && lower.encode_utf16().count() == 10 {
                let cut = lower
                    .char_indices()
                    .scan(0, |n, (index, ch)| {
                        let offset = *n;
                        *n += ch.len_utf16();
                        Some((offset, index))
                    })
                    .find(|&(offset, _)| offset == 4)
                    .map(|(_, index)| index)?;
                Some(format!("#{}", &lower[cut..]))
            } else {
                None
            }
        }
    };
    Some(named.to_owned())
}

fn resolve(raw: &str) -> String {
    let Some(key) = raw.strip_prefix("@string/") else {
        return raw.to_owned();
    };
    let value = match key {
        "busines_label" => "工作",
        "business_label" => "工作",
        "private_label" => "私人",
        "samples_label" => "示例",
        "web_accounts_label" => "网站账号",
        "login_field" => "登录名",
        "email_field" => "邮箱",
        "password_field" => "密码",
        "url_field" => "网址",
        "one_time_password_field" => "两步验证 (2FA)",
        "number_field" => "号码",
        "owner_field" => "持有人",
        "holder_field" => "持卡人",
        "expires_field" => "有效期",
        "cvv_field" => "CVV 安全码",
        "pin_field" => "PIN 码",
        "phone_field" => "电话",
        "blocking_field" => "挂失电话",
        "name_field" => "姓名",
        "birthday_field" => "出生日期",
        "issued_field" => "签发日期",
        "bank_field" => "银行",
        "account_field" => "账号",
        "type_field" => "类型",
        "swift_field" => "SWIFT 代码",
        "iban_field" => "IBAN",
        "class_field" => "等级",
        "network_field" => "Wi-Fi 名称",
        "ip_address_field" => "IP 地址",
        "admin_password_field" => "管理密码",
        "wifi_password_field" => "Wi-Fi 密码",
        "protocol_field" => "协议",
        "dns_field" => "主 DNS",
        "dns_2_field" => "备用 DNS",
        "key_field" => "密钥/激活码",
        "code_field" => "密码/代码",
        "google_sample" => "Google (示例)",
        "facebook_sample" => "Facebook (示例)",
        "twitter_sample" => "Twitter (示例)",
        "laptop_sample" => "笔记本电脑 (示例)",
        "passport_sample" => "护照 (示例)",
        "visa_card_sample" => "Visa 银行卡 (示例)",
        "note_sample" => "安全笔记 (示例)",
        "credit_card_template" => "信用卡模板",
        "web_account_template" => "网站账号模板",
        "email_account_template" => "邮箱账号模板",
        "login_password_template" => "账号密码模板",
        "code_template" => "独立密码模板",
        "id_passport_template" => "身份证/护照模板",
        "insurance_template" => "保险模板",
        "membership_template" => "会员卡模板",
        "bank_account_template" => "银行账户模板",
        "driving_license_template" => "驾驶证模板",
        "social_security_template" => "社保卡模板",
        "wifi_router_template" => "Wi-Fi 路由器模板",
        "internet_provider_template" => "宽带账号模板",
        "software_license_template" => "软件许可证模板",
        "another_template" => "自定义空白模板",
        _ => return key.replace('_', " "),
    };
    value.to_owned()
}
