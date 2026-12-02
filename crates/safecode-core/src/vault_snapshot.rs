use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use zeroize::Zeroizing;

pub const SNAPSHOT_VERSION: u32 = 3;
pub const MAX_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_ATTACHMENT_BYTES: usize = 50 * 1024 * 1024;
pub const MAX_ITEMS: usize = 100_000;
pub const MAX_FOLDERS: usize = 100_000;
pub const MAX_ATTACHMENTS: usize = 100_000;

#[derive(Debug, PartialEq, Eq)]
pub enum SnapshotError {
    InvalidInput,
    LimitExceeded,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotInput {
    vaults: Vec<VaultInput>,
    folders: Vec<FolderInput>,
    items: Vec<ItemInput>,
}

#[derive(Deserialize, Serialize)]
struct VaultInput {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FolderInput {
    id: String,
    vault_id: String,
    parent_id: Option<String>,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ItemInput {
    vault_id: String,
    folder_id: Option<String>,
    #[serde(rename = "type")]
    item_type: i64,
    is_favorite: bool,
    created_at: String,
    updated_at: String,
    deleted_at: Option<String>,
    payload: Value,
    attachments: Vec<AttachmentInput>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct AttachmentInput {
    file_name: String,
    mime_type: String,
    bytes: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotFolder {
    id: String,
    vault_id: String,
    parent_id: Option<String>,
    name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotItem {
    vault_id: String,
    folder_id: Option<String>,
    #[serde(rename = "type")]
    item_type: i64,
    is_favorite: bool,
    created_at: String,
    updated_at: String,
    deleted_at: Option<String>,
    payload: Value,
    attachments: Vec<AttachmentInput>,
}

#[derive(Serialize)]
struct Snapshot {
    version: u32,
    vaults: Vec<VaultInput>,
    folders: Vec<SnapshotFolder>,
    items: Vec<SnapshotItem>,
}

/// Validates references and assembles the canonical v3 backup snapshot.
pub fn build_snapshot(input: &[u8]) -> Result<Vec<u8>, SnapshotError> {
    if input.len() > MAX_SNAPSHOT_BYTES {
        return Err(SnapshotError::LimitExceeded);
    }
    let input: SnapshotInput =
        serde_json::from_slice(input).map_err(|_| SnapshotError::InvalidInput)?;
    if input.vaults.len() > MAX_ITEMS
        || input.folders.len() > MAX_FOLDERS
        || input.items.len() > MAX_ITEMS
    {
        return Err(SnapshotError::LimitExceeded);
    }
    if input.vaults.is_empty() {
        return Err(SnapshotError::InvalidInput);
    }

    let mut vault_ids = HashMap::with_capacity(input.vaults.len());
    for (index, vault) in input.vaults.iter().enumerate() {
        validate_text(&vault.id)?;
        validate_text(&vault.name)?;
        if vault_ids.insert(vault.id.as_str(), index).is_some() {
            return Err(SnapshotError::InvalidInput);
        }
    }
    let mut folder_vaults = HashMap::with_capacity(input.folders.len());
    for folder in &input.folders {
        validate_text(&folder.id)?;
        validate_text(&folder.name)?;
        if !vault_ids.contains_key(folder.vault_id.as_str())
            || folder_vaults
                .insert(folder.id.as_str(), folder.vault_id.as_str())
                .is_some()
        {
            return Err(SnapshotError::InvalidInput);
        }
    }
    for folder in &input.folders {
        if let Some(parent) = folder.parent_id.as_deref() {
            if folder_vaults.get(parent).copied() != Some(folder.vault_id.as_str()) {
                return Err(SnapshotError::InvalidInput);
            }
        }
    }

    let mut total_attachment_bytes = 0usize;
    let mut item_count = 0usize;
    let mut items = Vec::with_capacity(input.items.len());
    for item in input.items {
        if !vault_ids.contains_key(item.vault_id.as_str())
            || !(0..=11).contains(&item.item_type)
            || !item.payload.is_object()
        {
            return Err(SnapshotError::InvalidInput);
        }
        validate_text(&item.created_at)?;
        validate_text(&item.updated_at)?;
        if let Some(deleted_at) = item.deleted_at.as_deref() {
            validate_text(deleted_at)?;
        }
        let payload_attachments = item
            .payload
            .get("attachments")
            .and_then(Value::as_array)
            .ok_or(SnapshotError::InvalidInput)?;
        if !payload_attachments.is_empty() {
            return Err(SnapshotError::InvalidInput);
        }
        item_count = item_count
            .checked_add(item.attachments.len())
            .ok_or(SnapshotError::LimitExceeded)?;
        if item_count > MAX_ATTACHMENTS {
            return Err(SnapshotError::LimitExceeded);
        }
        for attachment in &item.attachments {
            validate_text(&attachment.file_name)?;
            validate_text(&attachment.mime_type)?;
            let decoded = Zeroizing::new(
                STANDARD
                    .decode(attachment.bytes.as_bytes())
                    .map_err(|_| SnapshotError::InvalidInput)?,
            );
            if decoded.len() > MAX_ATTACHMENT_BYTES {
                return Err(SnapshotError::LimitExceeded);
            }
            total_attachment_bytes = total_attachment_bytes
                .checked_add(decoded.len())
                .ok_or(SnapshotError::LimitExceeded)?;
            if total_attachment_bytes > MAX_SNAPSHOT_BYTES {
                return Err(SnapshotError::LimitExceeded);
            }
        }
        let folder_id = item.folder_id.filter(|folder| {
            folder_vaults.get(folder.as_str()).copied() == Some(item.vault_id.as_str())
        });
        items.push(SnapshotItem {
            vault_id: item.vault_id,
            folder_id,
            item_type: item.item_type,
            is_favorite: item.is_favorite,
            created_at: item.created_at,
            updated_at: item.updated_at,
            deleted_at: item.deleted_at,
            payload: item.payload,
            attachments: item.attachments,
        });
    }

    let folders = input
        .folders
        .into_iter()
        .map(|folder| SnapshotFolder {
            id: folder.id,
            vault_id: folder.vault_id,
            parent_id: folder.parent_id,
            name: folder.name,
        })
        .collect();
    let encoded = serde_json::to_vec(&Snapshot {
        version: SNAPSHOT_VERSION,
        vaults: input.vaults,
        folders,
        items,
    })
    .map_err(|_| SnapshotError::InvalidInput)?;
    if encoded.len() > MAX_SNAPSHOT_BYTES {
        return Err(SnapshotError::LimitExceeded);
    }
    Ok(encoded)
}

fn validate_text(value: &str) -> Result<(), SnapshotError> {
    if value.len() > 64 * 1024 || value.contains('\0') {
        return Err(SnapshotError::InvalidInput);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn assembles_a_snapshot_and_normalizes_cross_vault_folders() {
        let input = serde_json::to_vec(&json!({
            "vaults": [{"id": "v1", "name": "Primary"}],
            "folders": [{"id": "f1", "vaultId": "v1", "parentId": null, "name": "Root"}],
            "items": [{
                "vaultId": "v1",
                "folderId": "foreign",
                "type": 0,
                "isFavorite": false,
                "createdAt": "2026-01-01T00:00:00.000Z",
                "updatedAt": "2026-01-01T00:00:00.000Z",
                "deletedAt": null,
                "payload": {"title": "Example", "attachments": []},
                "attachments": [{"fileName": "x.bin", "mimeType": "application/octet-stream", "bytes": "AAEC"}]
            }]
        }))
        .unwrap();
        let output: Value = serde_json::from_slice(&build_snapshot(&input).unwrap()).unwrap();
        assert_eq!(output["version"], 3);
        assert_eq!(output["items"][0]["folderId"], Value::Null);
        assert_eq!(output["items"][0]["attachments"][0]["bytes"], "AAEC");
    }

    #[test]
    fn rejects_broken_references_embedded_attachments_and_bad_base64() {
        let base = json!({
            "vaults": [{"id": "v1", "name": "Primary"}],
            "folders": [],
            "items": [{
                "vaultId": "v1", "folderId": null, "type": 0, "isFavorite": false,
                "createdAt": "2026-01-01", "updatedAt": "2026-01-01", "deletedAt": null,
                "payload": {"title": "Example", "attachments": []}, "attachments": []
            }]
        });
        assert!(build_snapshot(&serde_json::to_vec(&base).unwrap()).is_ok());

        let mut broken = base.clone();
        broken["items"][0]["vaultId"] = json!("missing");
        assert_eq!(
            build_snapshot(&serde_json::to_vec(&broken).unwrap()),
            Err(SnapshotError::InvalidInput)
        );

        let mut embedded = base.clone();
        embedded["items"][0]["payload"]["attachments"] = json!([{"id": "must-be-separate"}]);
        assert_eq!(
            build_snapshot(&serde_json::to_vec(&embedded).unwrap()),
            Err(SnapshotError::InvalidInput)
        );

        let mut bad_base64 = base;
        bad_base64["items"][0]["attachments"] =
            json!([{"fileName": "x", "mimeType": "binary", "bytes": "!"}]);
        assert_eq!(
            build_snapshot(&serde_json::to_vec(&bad_base64).unwrap()),
            Err(SnapshotError::InvalidInput)
        );
    }
}
