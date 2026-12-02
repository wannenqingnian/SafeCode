use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

#[derive(Deserialize)]
struct Vault(String, bool, i64);

#[derive(Deserialize)]
struct Folder(String, String);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StructureRequest {
    vaults: [Vec<Vault>; 2],
    folders: [Vec<Folder>; 2],
    deleted_vault_ids: [Vec<String>; 2],
    deleted_folder_ids: [Vec<String>; 2],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StructurePlan<'a> {
    remap: Option<(&'a str, &'a str)>,
    vaults: Vec<(&'a str, usize, usize)>,
    folders: Vec<(usize, &'a str)>,
    deleted_vault_ids: Vec<&'a str>,
    deleted_folder_ids: Vec<&'a str>,
    needs_upload: bool,
}

fn union(values: &[Vec<String>; 2]) -> (Vec<&str>, HashSet<&str>) {
    let mut set = HashSet::new();
    let ordered = values
        .iter()
        .flatten()
        .map(String::as_str)
        .filter(|value| set.insert(*value))
        .collect();
    (ordered, set)
}

/// Merges ordered vault and folder metadata, returning indices into each concatenated input.
pub fn plan_structure(input: &[u8]) -> Result<Vec<u8>, PlanError> {
    let request: StructureRequest =
        serde_json::from_slice(input).map_err(|_| PlanError::InvalidInput)?;
    let [local_vaults, remote_vaults] = &request.vaults;
    let [local_folders, remote_folders] = &request.folders;
    let default = |vaults: &[Vault]| vaults.iter().position(|vault| vault.1);
    let remap = default(remote_vaults)
        .zip(default(local_vaults))
        .map(|(remote, local)| {
            (
                remote_vaults[remote].0.as_str(),
                local_vaults[local].0.as_str(),
            )
        });
    let mapped_vault = |id: &str| {
        remap
            .filter(|(remote, _)| *remote == id)
            .map(|(_, local)| local)
    };
    let (deleted_vault_ids, deleted_vaults) = union(&request.deleted_vault_ids);
    let (deleted_folder_ids, deleted_folders) = union(&request.deleted_folder_ids);

    let mut vaults: Vec<(&str, usize, usize)> = Vec::new();
    let mut vault_slots = HashMap::new();
    for (index, Vault(id, is_default, updated)) in
        local_vaults.iter().chain(remote_vaults).enumerate()
    {
        let is_remote = index >= local_vaults.len();
        let id = if is_remote {
            mapped_vault(id).unwrap_or(id)
        } else {
            id
        };
        if !is_default && deleted_vaults.contains(id) {
            continue;
        }
        let next = vaults.len();
        let slot = *vault_slots.entry(id).or_insert(next);
        if slot == next {
            vaults.push((id, index, index));
        } else if !is_remote {
            vaults[slot] = (id, index, index);
        } else {
            let prior = vaults[slot].2;
            let previous_update = if prior < local_vaults.len() {
                local_vaults[prior].2
            } else {
                remote_vaults[prior - local_vaults.len()].2
            };
            if *updated > previous_update {
                vaults[slot].2 = index;
            }
        }
    }

    let mut folders = Vec::new();
    let mut folder_slots = HashMap::new();
    for (index, Folder(id, vault)) in local_folders.iter().chain(remote_folders).enumerate() {
        let is_remote = index >= local_folders.len();
        let vault = if is_remote {
            mapped_vault(vault).unwrap_or(vault)
        } else {
            vault
        };
        if deleted_folders.contains(id.as_str()) || deleted_vaults.contains(vault) {
            continue;
        }
        let next = folders.len();
        let slot = *folder_slots.entry(id).or_insert(next);
        if slot == next {
            folders.push((index, vault));
        } else if !is_remote {
            folders[slot] = (index, vault);
        }
    }

    let remote_vault_ids: HashSet<_> = remote_vaults
        .iter()
        .map(|Vault(id, ..)| mapped_vault(id).unwrap_or(id))
        .collect();
    let remote_folder_ids: HashSet<_> = remote_folders.iter().map(|Folder(id, _)| id).collect();
    let missing_tombstone = |ids: &[Vec<String>; 2]| {
        let remote: HashSet<_> = ids[1].iter().collect();
        ids[0].iter().any(|id| !remote.contains(id))
    };
    let needs_upload = vault_slots.keys().any(|id| !remote_vault_ids.contains(id))
        || folder_slots
            .keys()
            .any(|id| !remote_folder_ids.contains(id))
        || missing_tombstone(&request.deleted_vault_ids)
        || missing_tombstone(&request.deleted_folder_ids);
    serde_json::to_vec(&StructurePlan {
        remap,
        vaults,
        folders,
        deleted_vault_ids,
        deleted_folder_ids,
        needs_upload,
    })
    .map_err(|_| PlanError::InvalidInput)
}

#[derive(Deserialize)]
struct Stamp(i64, i64);

#[derive(Deserialize)]
struct Candidate(
    Option<Stamp>,
    Option<Stamp>,
    Option<Value>,
    Option<Value>,
    bool,
);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    candidates: Vec<Candidate>,
    last_sync_at: Option<i64>,
    local_highest_revision: i64,
    remote_revision: Option<i64>,
    needs_upload: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Decision {
    action: u8,
    revision: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Plan {
    decisions: Vec<Decision>,
    needs_upload: bool,
    rollback_guarded: bool,
    next_vault_revision: i64,
}

#[derive(Debug)]
pub enum PlanError {
    InvalidInput,
    RevisionOverflow,
}

#[derive(Deserialize)]
struct HistoryEntry(Option<usize>, i64, i64);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FolderNode {
    id: String,
    parent_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FolderOrderRequest {
    folders: Vec<FolderNode>,
    existing_folder_ids: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FolderOrderPlan {
    ordered_ids: Vec<String>,
    orphan_ids: Vec<String>,
}

/// Orders folders so every parent is written before its children.
/// Folders whose parent is missing from both the batch and the local vault
/// are reported as orphans and attached to the vault root.
pub fn plan_folder_order(input: &[u8]) -> Result<Vec<u8>, PlanError> {
    let request: FolderOrderRequest =
        serde_json::from_slice(input).map_err(|_| PlanError::InvalidInput)?;
    let existing: HashSet<&str> = request
        .existing_folder_ids
        .iter()
        .map(String::as_str)
        .collect();
    let mut inserted: HashSet<&str> = HashSet::new();
    let mut ordered: Vec<&str> = Vec::with_capacity(request.folders.len());
    let mut remaining: Vec<&FolderNode> = request.folders.iter().collect();

    while !remaining.is_empty() {
        let mut progressed = false;
        let mut deferred: Vec<&FolderNode> = Vec::new();
        for folder in remaining {
            let parent_ready = match folder.parent_id.as_deref() {
                None => true,
                Some(parent) => inserted.contains(parent) || existing.contains(parent),
            };
            if parent_ready {
                inserted.insert(folder.id.as_str());
                ordered.push(folder.id.as_str());
                progressed = true;
            } else {
                deferred.push(folder);
            }
        }
        if !progressed {
            break;
        }
        remaining = deferred;
    }

    let orphans: Vec<String> = request
        .folders
        .iter()
        .filter(|folder| !inserted.contains(folder.id.as_str()))
        .map(|folder| folder.id.clone())
        .collect();

    serde_json::to_vec(&FolderOrderPlan {
        ordered_ids: ordered.into_iter().map(str::to_string).collect(),
        orphan_ids: orphans,
    })
    .map_err(|_| PlanError::InvalidInput)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConflictPlan {
    histories: Vec<Vec<usize>>,
    title_suffix: &'static str,
    copy_revision: u8,
    copy_is_favorite: bool,
    copy_clears_deletion: bool,
}

/// Plans history selection from anonymous password IDs and timestamps.
/// Each input row is in winner-history, loser-history, loser-current order.
pub fn plan_conflicts(input: &[u8]) -> Result<Vec<u8>, PlanError> {
    let requests: Vec<Vec<HistoryEntry>> =
        serde_json::from_slice(input).map_err(|_| PlanError::InvalidInput)?;
    let histories = requests
        .into_iter()
        .map(|entries| {
            let mut seen = HashSet::new();
            let mut history = Vec::new();
            for (index, HistoryEntry(password_id, millis, micros)) in
                entries.into_iter().enumerate()
            {
                if password_id.is_some_and(|id| seen.insert((id, millis))) {
                    history.push((index, micros));
                }
            }
            history.sort_unstable_by_key(|&(index, micros)| (std::cmp::Reverse(micros), index));
            history
                .into_iter()
                .take(30)
                .map(|(index, _)| index)
                .collect()
        })
        .collect();
    serde_json::to_vec(&ConflictPlan {
        histories,
        title_suffix: " (同步冲突副本)",
        copy_revision: 1,
        copy_is_favorite: false,
        copy_clears_deletion: true,
    })
    .map_err(|_| PlanError::InvalidInput)
}

#[repr(u8)]
enum Action {
    LocalOnly,
    RemoteOnly,
    SameLocal,
    SameRemote,
    LocalWins,
    RemoteWins,
    ConflictLocal,
    ConflictRemote,
    Purged,
}

/// Plans item conflicts from timestamps and exact Rust-side content comparison.
pub fn plan_items(input: &[u8]) -> Result<Vec<u8>, PlanError> {
    let request: Request = serde_json::from_slice(input).map_err(|_| PlanError::InvalidInput)?;
    let remote = request.remote_revision;
    let rollback_guarded = remote.is_some_and(|revision| revision < request.local_highest_revision);
    let mut needs_upload = request.needs_upload || remote.is_none() || rollback_guarded;
    let mut decisions = Vec::with_capacity(request.candidates.len());
    for Candidate(local, remote, local_content, remote_content, purged) in request.candidates {
        use Action::*;
        if purged {
            needs_upload |= remote.is_some();
            decisions.push(Decision {
                action: Purged as u8,
                revision: None,
            });
            continue;
        }
        let local_content = local_content.as_ref().map(canonical_content);
        let remote_content = remote_content.as_ref().map(canonical_content);
        let same_content =
            local_content.is_some() && remote_content.is_some() && local_content == remote_content;
        let (action, revision) = match (local, remote) {
            (Some(_), None) => (LocalOnly, None),
            (None, Some(_)) => (RemoteOnly, None),
            (None, None) => return Err(PlanError::InvalidInput),
            (Some(l), Some(r)) if same_content => {
                (if l.0 >= r.0 { SameLocal } else { SameRemote }, None)
            }
            (Some(l), Some(r)) => {
                let local_wins = (l.0, l.1) >= (r.0, r.1);
                let concurrent = request
                    .last_sync_at
                    .is_some_and(|watermark| l.1 > watermark && r.1 > watermark);
                if concurrent {
                    let rev =
                        l.0.max(r.0)
                            .checked_add(1)
                            .ok_or(PlanError::RevisionOverflow)?;
                    (
                        if local_wins {
                            ConflictLocal
                        } else {
                            ConflictRemote
                        },
                        Some(rev),
                    )
                } else {
                    (if local_wins { LocalWins } else { RemoteWins }, None)
                }
            }
        };
        needs_upload |= matches!(
            action,
            LocalOnly | LocalWins | ConflictLocal | ConflictRemote
        );
        decisions.push(Decision {
            action: action as u8,
            revision,
        });
    }
    let base = request.local_highest_revision.max(remote.unwrap_or(0));
    let next_vault_revision = base
        .checked_add(i64::from(needs_upload))
        .ok_or(PlanError::RevisionOverflow)?;
    serde_json::to_vec(&Plan {
        decisions,
        needs_upload,
        rollback_guarded,
        next_vault_revision,
    })
    .map_err(|_| PlanError::InvalidInput)
}

fn canonical_content(value: &Value) -> String {
    fn canonicalize(value: &Value) -> Value {
        match value {
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(key, value)| (key.clone(), canonicalize(value)))
                    .collect(),
            ),
            Value::Array(values) => Value::Array(values.iter().map(canonicalize).collect()),
            _ => value.clone(),
        }
    }
    canonicalize(value).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn conflict_plan_filters_duplicate_history_and_limits_output() {
        let mut rows = vec![
            json!([0, 50, 50001]),
            json!([0, 50, 50009]),
            json!([null, 60, 60000]),
            json!([1, 50, 50001]),
        ];
        rows.extend((0..40).map(|index| json!([2 + index, index, index * 1000])));
        let input = serde_json::to_vec(&vec![rows]).unwrap();
        let result: Value = serde_json::from_slice(&plan_conflicts(&input).unwrap()).unwrap();
        let indices = result["histories"][0].as_array().unwrap();
        assert_eq!(indices.len(), 30);
        assert_eq!(indices[0], 0);
        assert_eq!(indices[1], 3);
        assert_eq!(indices[2], 43);
        assert_eq!(result["copyRevision"], 1);
        assert_eq!(result["copyIsFavorite"], false);
        assert_eq!(result["copyClearsDeletion"], true);
    }

    #[test]
    fn folder_order_puts_parents_first_and_reports_orphans() {
        let input = json!({
            "folders": [
                {"id": "child", "parentId": "parent"},
                {"id": "parent", "parentId": null},
                {"id": "root", "parentId": null},
                {"id": "attached", "parentId": "local"},
                {"id": "orphan", "parentId": "missing"}
            ],
            "existingFolderIds": ["local"]
        });
        let result: Value = serde_json::from_slice(
            &plan_folder_order(&serde_json::to_vec(&input).unwrap()).unwrap(),
        )
        .unwrap();
        let ordered: Vec<&str> = result["orderedIds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        assert_eq!(ordered, ["parent", "root", "attached", "child"]);
        assert_eq!(result["orphanIds"], json!(["orphan"]));
    }

    #[test]
    fn folder_order_stops_on_parent_cycles() {
        let input = json!({
            "folders": [
                {"id": "a", "parentId": "b"},
                {"id": "b", "parentId": "a"}
            ],
            "existingFolderIds": []
        });
        let result: Value = serde_json::from_slice(
            &plan_folder_order(&serde_json::to_vec(&input).unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(result["orderedIds"], json!([]));
        assert_eq!(result["orphanIds"], json!(["a", "b"]));
    }

    #[test]
    fn plans_all_item_outcomes_and_rejects_revision_overflow() {
        let input = json!({
            "candidates": [
                [[1,10],null,"local",null,false], [null,[2,20],null,"remote",false],
                [[2,10],[1,20],"same","same",false], [[1,20],[2,10],"same","same",false],
                [[1,10],[1,10],"local","remote",false], [[1,10],[1,11],"local","remote",false],
                [[3,22],[3,21],"local","remote",false], [[3,21],[3,22],"local","remote",false],
                [null,[4,23],null,"remote",true]
            ],
            "lastSyncAt":20,"localHighestRevision":10,"remoteRevision":7,"needsUpload":false,
        });
        let output = plan_items(&serde_json::to_vec(&input).unwrap()).unwrap();
        let plan: Value = serde_json::from_slice(&output).unwrap();
        let actions: Vec<_> = plan["decisions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|action| action["action"].as_u64().unwrap())
            .collect();
        assert_eq!(actions, [0, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(plan["decisions"][6]["revision"], 4);
        assert_eq!(plan["decisions"][7]["revision"], 4);
        assert_eq!(plan["needsUpload"], true);
        assert_eq!(plan["rollbackGuarded"], true);
        assert_eq!(plan["nextVaultRevision"], 11);

        let overflow = json!({
            "candidates": [],"lastSyncAt": null,"localHighestRevision": i64::MAX,
            "remoteRevision": null,"needsUpload": false,
        });
        assert!(matches!(
            plan_items(&serde_json::to_vec(&overflow).unwrap()),
            Err(PlanError::RevisionOverflow)
        ));
    }

    #[test]
    fn canonical_content_ignores_nested_object_key_order() {
        let left = json!({"payload": {"title": "Example", "fields": [{"value": "a", "id": "1"}]}});
        let right = json!({"payload": {"fields": [{"id": "1", "value": "a"}], "title": "Example"}});
        assert_eq!(canonical_content(&left), canonical_content(&right));
    }
}
