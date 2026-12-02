use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use zeroize::Zeroize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MatchKey {
    source_id: Option<String>,
    title: String,
    username: String,
    host: String,
}

impl MatchKey {
    fn fingerprint(&self) -> String {
        let normalize = |value: &str| {
            value
                .trim_matches(|ch: char| ch.is_whitespace() || ch == '\u{feff}')
                .to_lowercase()
        };
        format!(
            "{}|{}|{}",
            normalize(&self.title),
            normalize(&self.username),
            self.host.to_lowercase()
        )
    }
}

#[derive(Deserialize)]
struct MatchRequest {
    existing: Vec<MatchKey>,
    incoming: Vec<MatchKey>,
}

/// Returns the matching existing index for each incoming card, or null.
pub fn match_cards(input: &[u8]) -> Result<Vec<u8>, serde_json::Error> {
    let request: MatchRequest = serde_json::from_slice(input)?;
    let mut source_ids = HashMap::new();
    let mut fingerprints = HashMap::new();
    for (index, key) in request.existing.iter().enumerate() {
        if let Some(id) = &key.source_id {
            source_ids.insert(id, index);
        }
        fingerprints.insert(key.fingerprint(), index);
    }
    let matches: Vec<_> = request
        .incoming
        .iter()
        .map(|key| {
            key.source_id
                .as_ref()
                .and_then(|id| source_ids.get(id))
                .or_else(|| fingerprints.get(&key.fingerprint()))
                .copied()
        })
        .collect();
    serde_json::to_vec(&matches)
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct MergeFields {
    username: String,
    password: String,
    email: String,
    phone: String,
    totp_uri: String,
    notes: String,
    urls: Vec<String>,
    tags: Vec<String>,
    custom_fields: Vec<Value>,
    extra_fields: Vec<(String, String)>,
    password_history: Vec<Value>,
}

impl Drop for MergeFields {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        self.email.zeroize();
        self.phone.zeroize();
        self.totp_uri.zeroize();
        self.notes.zeroize();
        self.urls.zeroize();
        self.tags.zeroize();
        for (_, value) in &mut self.extra_fields {
            value.zeroize();
        }
        for record in self
            .custom_fields
            .iter_mut()
            .chain(self.password_history.iter_mut())
        {
            if let Some(fields) = record.as_object_mut() {
                for value in fields.values_mut() {
                    if let Value::String(text) = value {
                        text.zeroize();
                    }
                }
            }
        }
    }
}

fn fill_empty(existing: &mut String, incoming: &mut String) {
    if existing.is_empty() {
        std::mem::swap(existing, incoming);
    }
}

fn ordered_union(existing: &mut Vec<String>, incoming: &mut Vec<String>) {
    let mut seen = HashSet::new();
    let mut combined = Vec::new();
    for mut value in existing.drain(..).chain(incoming.drain(..)) {
        if seen.insert(value.clone()) {
            combined.push(value);
        } else {
            value.zeroize();
        }
    }
    *existing = combined;
    for mut value in seen {
        value.zeroize();
    }
}

/// Returns the fields changed by the existing SafeInCloud merge policy.
pub fn merge_cards(input: &[u8]) -> Result<Vec<u8>, serde_json::Error> {
    let (mut old, mut new): (MergeFields, MergeFields) = serde_json::from_slice(input)?;
    fill_empty(&mut old.username, &mut new.username);
    fill_empty(&mut old.password, &mut new.password);
    fill_empty(&mut old.email, &mut new.email);
    fill_empty(&mut old.phone, &mut new.phone);
    fill_empty(&mut old.totp_uri, &mut new.totp_uri);
    if old.notes.is_empty() {
        std::mem::swap(&mut old.notes, &mut new.notes);
    } else if !new.notes.is_empty() && old.notes != new.notes {
        old.notes.push_str("\n---\n");
        old.notes.push_str(&new.notes);
    }
    ordered_union(&mut old.urls, &mut new.urls);
    ordered_union(&mut old.tags, &mut new.tags);
    old.custom_fields.append(&mut new.custom_fields);
    old.password_history.append(&mut new.password_history);
    let mut indices = HashMap::new();
    for (index, (key, _)) in new.extra_fields.iter().enumerate() {
        indices.insert(key.clone(), index);
    }
    for (key, mut value) in old.extra_fields.drain(..) {
        if let Some(&index) = indices.get(&key) {
            std::mem::swap(&mut new.extra_fields[index].1, &mut value);
            value.zeroize();
        } else {
            indices.insert(key.clone(), new.extra_fields.len());
            new.extra_fields.push((key, value));
        }
    }
    std::mem::swap(&mut old.extra_fields, &mut new.extra_fields);
    serde_json::to_vec(&old)
}
