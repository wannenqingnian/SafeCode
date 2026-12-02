use crate::password_generator;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use zeroize::Zeroize;

pub const STALE_THRESHOLD_MS: i64 = 180 * 24 * 60 * 60 * 1_000;
const MAX_ITEMS: usize = 100_000;
const MAX_ID_BYTES: usize = 4_096;
const MAX_PASSWORD_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditInput {
    items: Vec<AuditItem>,
    now_ms: i64,
    breached_count: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditItem {
    id: String,
    password: String,
    updated_at_ms: i64,
    is_deleted: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuditOutput {
    total_checked: usize,
    security_score: u8,
    weak_ids: Vec<String>,
    reused_groups: Vec<Vec<String>>,
    stale_ids: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuditError {
    InvalidInput,
    LimitExceeded,
}

/// Computes the security center report using identifiers only in its output.
pub fn analyze(input: &[u8]) -> Result<Vec<u8>, AuditError> {
    let mut input: AuditInput =
        serde_json::from_slice(input).map_err(|_| AuditError::InvalidInput)?;
    if input.items.len() > MAX_ITEMS {
        return Err(AuditError::LimitExceeded);
    }
    if input.now_ms < 0 || input.breached_count > input.items.len() {
        return Err(AuditError::InvalidInput);
    }
    let mut ids = HashMap::with_capacity(input.items.len());
    for item in &input.items {
        if item.id.len() > MAX_ID_BYTES
            || item.password.len() > MAX_PASSWORD_BYTES
            || ids.insert(item.id.as_str(), ()).is_some()
        {
            return Err(AuditError::InvalidInput);
        }
    }

    let active: Vec<usize> = input
        .items
        .iter()
        .enumerate()
        .filter_map(|(index, item)| {
            (!item.is_deleted && !item.password.is_empty()).then_some(index)
        })
        .collect();
    let total = active.len();
    if total == 0 {
        zeroize_passwords(&mut input.items);
        return serde_json::to_vec(&AuditOutput {
            total_checked: 0,
            security_score: 100,
            weak_ids: Vec::new(),
            reused_groups: Vec::new(),
            stale_ids: Vec::new(),
        })
        .map_err(|_| AuditError::InvalidInput);
    }

    let mut weak_ids = Vec::new();
    let mut stale_ids = Vec::new();
    let mut by_password: HashMap<&str, usize> = HashMap::new();
    let mut reused_groups: Vec<Vec<usize>> = Vec::new();
    for &index in &active {
        let item = &input.items[index];
        let strength = password_generator::evaluate_strength(
            &item.password.encode_utf16().collect::<Vec<_>>(),
        );
        if strength.score < 50 {
            weak_ids.push(index);
        }
        if input.now_ms.saturating_sub(item.updated_at_ms) > STALE_THRESHOLD_MS {
            stale_ids.push(index);
        }
        if let Some(&group_index) = by_password.get(item.password.as_str()) {
            reused_groups[group_index].push(index);
        } else {
            by_password.insert(item.password.as_str(), reused_groups.len());
            reused_groups.push(vec![index]);
        }
    }
    reused_groups.retain(|group| group.len() > 1);

    let reused_count = reused_groups.iter().map(Vec::len).sum::<usize>();
    let weak_penalty = weak_ids.len() as f64 / total as f64 * 40.0;
    let reused_penalty = reused_count as f64 / total as f64 * 35.0;
    let stale_penalty = stale_ids.len() as f64 / total as f64 * 15.0;
    let breached_penalty = input.breached_count as f64 / total as f64 * 45.0;
    let security_score = (100.0 - weak_penalty - reused_penalty - stale_penalty - breached_penalty)
        .round()
        .clamp(0.0, 100.0) as u8;

    let item_ids = |indices: Vec<usize>| {
        indices
            .into_iter()
            .map(|index| input.items[index].id.clone())
            .collect::<Vec<_>>()
    };
    let output = AuditOutput {
        total_checked: total,
        security_score,
        weak_ids: item_ids(weak_ids),
        reused_groups: reused_groups.into_iter().map(item_ids).collect(),
        stale_ids: item_ids(stale_ids),
    };
    zeroize_passwords(&mut input.items);
    serde_json::to_vec(&output).map_err(|_| AuditError::InvalidInput)
}

fn zeroize_passwords(items: &mut [AuditItem]) {
    for item in items {
        item.password.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn reports_weak_reused_stale_breached_items_and_preserves_order() {
        let input = json!({
            "nowMs": 200_i64 * 24 * 60 * 60 * 1000,
            "breachedCount": 1,
            "items": [
                {"id":"weak","password":"123456","updatedAtMs":0,"isDeleted":false},
                {"id":"strong-a","password":"V7!k#Q2p@L9z","updatedAtMs":199_i64*24*60*60*1000,"isDeleted":false},
                {"id":"strong-b","password":"V7!k#Q2p@L9z","updatedAtMs":199_i64*24*60*60*1000,"isDeleted":false},
                {"id":"deleted","password":"123456","updatedAtMs":0,"isDeleted":true}
            ]
        });
        let output: Value =
            serde_json::from_slice(&analyze(&serde_json::to_vec(&input).unwrap()).unwrap())
                .unwrap();
        assert_eq!(output["totalChecked"], 3);
        assert_eq!(output["weakIds"], json!(["weak"]));
        assert_eq!(output["reusedGroups"], json!([["strong-a", "strong-b"]]));
        assert_eq!(output["staleIds"], json!(["weak"]));
        assert!(output["securityScore"].as_u64().unwrap() < 100);
    }

    #[test]
    fn empty_vault_scores_one_hundred_and_duplicate_ids_are_rejected() {
        let empty = json!({"nowMs":0,"breachedCount":0,"items":[]});
        let output: Value =
            serde_json::from_slice(&analyze(&serde_json::to_vec(&empty).unwrap()).unwrap())
                .unwrap();
        assert_eq!(output["securityScore"], 100);

        let duplicate = json!({
            "nowMs":0,"breachedCount":0,
            "items":[
                {"id":"same","password":"a","updatedAtMs":0,"isDeleted":false},
                {"id":"same","password":"b","updatedAtMs":0,"isDeleted":false}
            ]
        });
        assert_eq!(
            analyze(&serde_json::to_vec(&duplicate).unwrap()),
            Err(AuditError::InvalidInput),
        );
    }
}
