//! Native storage for the v4 SQLite vault.
use crate::crypto::{self, AeadAlgorithm};
use base64::{engine::general_purpose::STANDARD, Engine};
use rusqlite::{named_params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    LazyLock, Mutex,
};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Debug)]
pub enum VaultReadError {
    Sqlite(rusqlite::Error),
    Schema(i64),
    InvalidBox,
    AuthenticationFailed,
    Purged,
    UnrecognizedSchema,
    InvalidTransaction,
    StaleKeyMetadata,
}

impl From<rusqlite::Error> for VaultReadError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

pub struct SqliteVaultReader(Connection);

#[derive(Deserialize)]
pub(crate) struct ItemRow {
    id: String,
    vault_id: String,
    encrypted_item_key: String,
    encrypted_payload: String,
    aad_version: i64,
    revision: i64,
    created_at: i64,
    updated_at: i64,
}

fn open_connection(path: &Path, flags: OpenFlags) -> Result<Connection, VaultReadError> {
    let connection = Connection::open_with_flags(path, flags)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.pragma_update(None, "trusted_schema", false)?;
    Ok(connection)
}

fn open_v4(path: &Path, flags: OpenFlags) -> Result<Connection, VaultReadError> {
    let connection = open_connection(path, flags)?;
    let version = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version != 4 {
        return Err(VaultReadError::Schema(version));
    }
    Ok(connection)
}

pub(crate) fn prepare_schema(path: &Path) -> Result<(), VaultReadError> {
    let mut conn = open_connection(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
    )?;
    conn.pragma_update(None, "foreign_keys", true)?;
    conn.pragma_update(None, "secure_delete", true)?;
    let txn = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = txn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    match version {
        4 => return Ok(txn.commit()?),
        0 => {
            let has_objects: bool = txn.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*')",
                [],
                |row| row.get(0),
            )?;
            if has_objects {
                return Err(VaultReadError::UnrecognizedSchema);
            }
            txn.execute_batch(include_str!("sqlite_schema/v2.sql"))?;
        }
        2 | 3 => {}
        // The old Dart v1 upgrade drops tables. Preserve those files for recovery.
        _ => return Err(VaultReadError::Schema(version)),
    }
    if version < 3 {
        txn.execute_batch(include_str!("sqlite_schema/v3.sql"))?;
    }
    txn.execute_batch(include_str!("sqlite_schema/v4.sql"))?;
    let tables: i64 = txn.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name IN
            ('local_meta','vaults','items','sync_outbox','folders','attachments','purged_items')",
        [],
        |row| row.get(0),
    )?;
    if tables != 7 {
        return Err(VaultReadError::UnrecognizedSchema);
    }
    txn.pragma_update(None, "user_version", 4)?;
    Ok(txn.commit()?)
}

pub(crate) fn list_items(path: &Path) -> Result<Vec<Value>, VaultReadError> {
    let conn = open_v4(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    item_rows(&conn)
}

fn item_rows(conn: &Connection) -> Result<Vec<Value>, VaultReadError> {
    let mut stmt = conn.prepare(
        "SELECT id, vault_id, encrypted_item_key, encrypted_payload,
                revision, created_at, updated_at FROM items",
    )?;
    let rows = stmt.query_map([], |r| {
        // Keep the item ID so Dart can report an invalid row without hiding other items.
        Ok(json!({
            "id": r.get::<_, String>(0)?,
            "vault_id": r.get::<_, String>(1)?,
            "encrypted_item_key": r.get::<_, String>(2).ok(),
            "encrypted_payload": r.get::<_, String>(3).ok(),
            "revision": r.get::<_, i64>(4).ok(),
            "created_at": r.get::<_, i64>(5).ok(),
            "updated_at": r.get::<_, i64>(6).ok(),
        }))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub(crate) fn read_contents(path: &Path) -> Result<Value, VaultReadError> {
    let mut conn = open_v4(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let txn = conn.transaction()?;
    let vaults = txn.prepare(
        "SELECT id, encrypted_name, encrypted_vault_key, is_default, created_at, updated_at FROM vaults",
    )?.query_map([], |r| Ok(json!({
        "id": r.get::<_, String>(0)?, "encrypted_name": r.get::<_, String>(1)?,
        "encrypted_vault_key": r.get::<_, String>(2)?, "is_default": r.get::<_, i64>(3)?,
        "created_at": r.get::<_, i64>(4)?, "updated_at": r.get::<_, i64>(5)?,
    })))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let folders = txn.prepare(
        "SELECT id, vault_id, parent_id, encrypted_name, created_at FROM folders",
    )?.query_map([], |r| Ok(json!({
        "id": r.get::<_, String>(0)?, "vault_id": r.get::<_, String>(1)?,
        "parent_id": r.get::<_, Option<String>>(2)?, "encrypted_name": r.get::<_, String>(3).ok(),
        "created_at": r.get::<_, i64>(4).ok(),
    })))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let items = item_rows(&txn)?;
    txn.commit()?;
    Ok(json!({ "vaults": vaults, "folders": folders, "items": items }))
}

pub(crate) fn read_metadata(
    path: &Path,
    key: Option<&str>,
) -> Result<HashMap<String, String>, VaultReadError> {
    let conn = open_v4(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let sql = match key {
        Some(_) => "SELECT key, value FROM local_meta WHERE key = ?1",
        None => "SELECT key, value FROM local_meta",
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(key), |r| {
        Ok((r.get(0)?, r.get(1)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub(crate) fn write_metadata(
    path: &Path,
    key: &str,
    value: Option<&str>,
) -> Result<(), VaultReadError> {
    write_transaction(path, |txn| {
        if let Some(value) = value {
            txn.execute(
                "INSERT OR REPLACE INTO local_meta(key, value) VALUES (?1, ?2)",
                [key, value],
            )?;
        } else {
            txn.execute("DELETE FROM local_meta WHERE key = ?1", [key])?;
        }
        Ok(())
    })
}

pub(crate) fn commit_key_metadata(
    path: &Path,
    expected: HashMap<String, Option<String>>,
    updates: HashMap<String, String>,
    initial_vault: Option<VaultRow>,
) -> Result<(), VaultReadError> {
    write_transaction(path, |txn| {
        for (key, expected_value) in expected {
            let current: Option<String> = txn
                .query_row(
                    "SELECT value FROM local_meta WHERE key = ?1",
                    [&key],
                    |row| row.get(0),
                )
                .optional()?;
            if current != expected_value {
                return Err(VaultReadError::StaleKeyMetadata);
            }
        }
        let mut stmt =
            txn.prepare("INSERT OR REPLACE INTO local_meta(key, value) VALUES (?1, ?2)")?;
        for (key, value) in updates {
            stmt.execute([key, value])?;
        }
        if let Some(vault) = initial_vault {
            insert_vault(txn, vault)?;
        }
        Ok(())
    })
}

pub(crate) fn list_purged_ids(path: &Path) -> Result<Vec<String>, VaultReadError> {
    let conn = open_v4(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut stmt = conn.prepare("SELECT id FROM purged_items")?;
    let rows = stmt.query_map([], |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub(crate) fn increment_unlock_failures(path: &Path) -> Result<i64, VaultReadError> {
    let mut next = 0;
    write_transaction(path, |txn| {
        let previous: Option<String> = txn
            .query_row(
                "SELECT value FROM local_meta WHERE key = 'failed_unlock_count'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        next = previous
            .and_then(|value| value.trim().parse::<i64>().ok())
            .unwrap_or_default()
            .saturating_add(1);
        txn.execute(
            "INSERT OR REPLACE INTO local_meta(key,value) VALUES ('failed_unlock_count',?1)",
            [next.to_string()],
        )?;
        Ok(())
    })?;
    Ok(next)
}

pub(crate) fn erase_local_data(path: &Path) -> Result<(), VaultReadError> {
    write_transaction(path, |txn| {
        txn.execute_batch("DELETE FROM attachments; DELETE FROM items; DELETE FROM folders;
            DELETE FROM vaults; DELETE FROM sync_outbox; DELETE FROM purged_items; DELETE FROM local_meta;")?;
        Ok(())
    })
}

fn write_transaction(
    path: &Path,
    write: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<(), VaultReadError>,
) -> Result<(), VaultReadError> {
    let mut conn = open_v4(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.pragma_update(None, "foreign_keys", true)?;
    conn.pragma_update(None, "secure_delete", true)?;
    let txn = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    write(&txn)?;
    Ok(txn.commit()?)
}

pub(crate) fn upsert_item(
    path: &Path,
    item: ItemRow,
    queued_at: i64,
) -> Result<(), VaultReadError> {
    write_transaction(path, |txn| write_item(txn, item, queued_at))
}

pub(crate) fn write_item(
    txn: &Connection,
    item: ItemRow,
    queued_at: i64,
) -> Result<(), VaultReadError> {
    let purged: bool = txn.query_row(
        "SELECT EXISTS(SELECT 1 FROM purged_items WHERE id = ?1)",
        [&item.id],
        |r| r.get(0),
    )?;
    if purged {
        return Err(VaultReadError::Purged);
    }
    txn.execute(
        "INSERT INTO items(id, vault_id, encrypted_item_key, encrypted_payload,
                aad_version, revision, created_at, updated_at)
             VALUES (:id, :vault, :key, :payload, :aad, :rev, :created, :updated)
             ON CONFLICT(id) DO UPDATE SET vault_id = excluded.vault_id,
                encrypted_item_key = excluded.encrypted_item_key,
                encrypted_payload = excluded.encrypted_payload, aad_version = excluded.aad_version,
                revision = excluded.revision, created_at = excluded.created_at,
                updated_at = excluded.updated_at",
        named_params! {
            ":id": item.id, ":vault": item.vault_id, ":key": item.encrypted_item_key,
            ":payload": item.encrypted_payload, ":aad": item.aad_version,
            ":rev": item.revision, ":created": item.created_at, ":updated": item.updated_at,
        },
    )?;
    txn.execute(
        "INSERT INTO sync_outbox(entity_type, entity_id, operation, base_revision, queued_at)
             VALUES ('item', ?1, 'UPSERT', ?2, ?3)",
        (&item.id, item.revision, queued_at),
    )?;
    Ok(())
}

static TRANSACTIONS: LazyLock<Mutex<HashMap<u64, Connection>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_TRANSACTION: AtomicU64 = AtomicU64::new(1);

pub(crate) fn begin_items(path: &Path) -> Result<u64, VaultReadError> {
    let conn = open_v4(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.pragma_update(None, "foreign_keys", true)?;
    conn.pragma_update(None, "secure_delete", true)?;
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let id = NEXT_TRANSACTION.fetch_add(1, Ordering::Relaxed);
    TRANSACTIONS
        .lock()
        .map_err(|_| VaultReadError::InvalidTransaction)?
        .insert(id, conn);
    Ok(id)
}

pub(crate) fn with_items<T>(
    id: u64,
    run: impl FnOnce(&Connection) -> Result<T, VaultReadError>,
) -> Result<T, VaultReadError> {
    let transactions = TRANSACTIONS
        .lock()
        .map_err(|_| VaultReadError::InvalidTransaction)?;
    let conn = transactions
        .get(&id)
        .ok_or(VaultReadError::InvalidTransaction)?;
    run(conn)
}

pub(crate) fn finish_items(id: u64, commit: bool) -> Result<(), VaultReadError> {
    let conn = TRANSACTIONS
        .lock()
        .map_err(|_| VaultReadError::InvalidTransaction)?
        .remove(&id);
    if let Some(conn) = conn {
        conn.execute_batch(if commit { "COMMIT" } else { "ROLLBACK" })?;
    } else if commit {
        return Err(VaultReadError::InvalidTransaction);
    }
    Ok(())
}

#[derive(Deserialize)]
pub(crate) struct AttachmentRow {
    id: String,
    vault_id: String,
    item_id: String,
    encrypted_key: String,
    encrypted_meta: String,
    ciphertext_sha256: String,
    byte_size: i64,
    created_at: i64,
}

pub(crate) fn insert_attachment(
    conn: &Connection,
    row: AttachmentRow,
    blob: &[u8],
    replace: bool,
) -> Result<(), VaultReadError> {
    let insert = if replace {
        "INSERT OR REPLACE"
    } else {
        "INSERT"
    };
    let sql = format!(
        "{insert} INTO attachments(id, vault_id, item_id, encrypted_key,
        encrypted_meta, encrypted_blob, ciphertext_sha256, byte_size, created_at)
        VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)"
    );
    conn.execute(
        &sql,
        (
            row.id,
            row.vault_id,
            row.item_id,
            row.encrypted_key,
            row.encrypted_meta,
            blob,
            row.ciphertext_sha256,
            row.byte_size,
            row.created_at,
        ),
    )?;
    Ok(())
}

pub(crate) fn delete_attachment(
    conn: &Connection,
    item: &str,
    attachment: &str,
) -> Result<(), VaultReadError> {
    conn.execute(
        "DELETE FROM attachments WHERE id = ?1 AND item_id = ?2",
        (attachment, item),
    )?;
    Ok(())
}

pub(crate) fn read_attachment(path: &Path, id: &str) -> Result<Vec<u8>, VaultReadError> {
    let conn = open_v4(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let row = conn.query_row(
        "SELECT vault_id, item_id, encrypted_key, encrypted_blob FROM attachments WHERE id = ?1",
        [id],
        |r| Ok(([r.get::<_, String>(0)?, r.get(1)?, r.get(2)?], r.get::<_, Vec<u8>>(3)?)),
    ).optional()?;
    let Some((metadata, blob)) = row else {
        return Ok(Vec::new());
    };
    // Three length-prefixed UTF-8 fields followed by the original SQLite BLOB.
    let mut result =
        Vec::with_capacity(12 + metadata.iter().map(String::len).sum::<usize>() + blob.len());
    for field in metadata {
        let len = u32::try_from(field.len()).map_err(|_| VaultReadError::InvalidBox)?;
        result.extend_from_slice(&len.to_le_bytes());
        result.extend_from_slice(field.as_bytes());
    }
    result.extend_from_slice(&blob);
    Ok(result)
}

pub(crate) fn has_attachment(path: &Path, id: &str) -> Result<bool, VaultReadError> {
    let conn = open_v4(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM attachments WHERE id = ?1)",
        [id],
        |r| r.get(0),
    )?)
}

#[derive(Deserialize)]
pub(crate) struct VaultRow {
    id: String,
    encrypted_name: String,
    encrypted_vault_key: String,
    key_version: i64,
    is_default: i64,
    created_at: i64,
    updated_at: i64,
}

pub(crate) fn insert_vault(conn: &Connection, row: VaultRow) -> Result<(), VaultReadError> {
    conn.execute(
        "INSERT INTO vaults(id, encrypted_name, encrypted_vault_key, key_version, is_default, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        (row.id, row.encrypted_name, row.encrypted_vault_key, row.key_version,
         row.is_default, row.created_at, row.updated_at),
    )?;
    Ok(())
}

#[derive(Deserialize)]
pub(crate) struct FolderRow {
    id: String,
    vault_id: String,
    parent_id: Option<String>,
    encrypted_name: String,
    created_at: i64,
}

pub(crate) fn insert_folder(conn: &Connection, row: FolderRow) -> Result<(), VaultReadError> {
    conn.execute(
        "INSERT INTO folders(id, vault_id, parent_id, encrypted_name, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        (row.id, row.vault_id, row.parent_id, row.encrypted_name, row.created_at),
    )?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum StructureChange {
    RenameVault {
        id: String,
        name: String,
        updated_at: i64,
    },
    RenameFolder {
        id: String,
        name: String,
    },
    ReparentFolder {
        id: String,
        parent_id: Option<String>,
    },
    Tombstones {
        vault: bool,
        ids: Vec<String>,
    },
    DeleteVault {
        id: String,
    },
    DeleteFolder {
        id: String,
    },
}

fn record_tombstones(
    conn: &Connection,
    vault: bool,
    ids: Vec<String>,
) -> Result<(), VaultReadError> {
    let key = if vault {
        "sync_deleted_vault_ids"
    } else {
        "sync_deleted_folder_ids"
    };
    let raw = conn
        .query_row("SELECT value FROM local_meta WHERE key = ?1", [key], |r| {
            r.get::<_, String>(0)
        })
        .optional()?;
    let mut prior = raw
        .as_deref()
        .and_then(|value| serde_json::from_str::<Vec<Value>>(value).ok())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect::<std::collections::BTreeSet<_>>();
    prior.extend(ids);
    let encoded = serde_json::to_string(&prior).map_err(|_| VaultReadError::InvalidBox)?;
    conn.execute(
        "INSERT OR REPLACE INTO local_meta(key, value) VALUES (?1, ?2)",
        (key, encoded),
    )?;
    Ok(())
}

pub(crate) fn write_structure(
    conn: &Connection,
    change: StructureChange,
) -> Result<(), VaultReadError> {
    match change {
        StructureChange::RenameVault {
            id,
            name,
            updated_at,
        } => {
            conn.execute(
                "UPDATE vaults SET encrypted_name = ?1, updated_at = ?2 WHERE id = ?3",
                (name, updated_at, id),
            )?;
        }
        StructureChange::RenameFolder { id, name } => {
            conn.execute(
                "UPDATE folders SET encrypted_name = ?1 WHERE id = ?2",
                (name, id),
            )?;
        }
        StructureChange::ReparentFolder { id, parent_id } => {
            conn.execute(
                "UPDATE folders SET parent_id = ?1 WHERE id = ?2",
                (parent_id, id),
            )?;
        }
        StructureChange::Tombstones { vault, ids } => record_tombstones(conn, vault, ids)?,
        StructureChange::DeleteVault { id } => {
            let allowed: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM vaults WHERE id = ?1 AND is_default = 0)
                    AND (SELECT count(*) FROM vaults) > 1",
                [&id],
                |r| r.get(0),
            )?;
            if !allowed {
                return Err(VaultReadError::InvalidTransaction);
            }
            conn.execute(
                "INSERT OR IGNORE INTO purged_items(id) SELECT id FROM items WHERE vault_id = ?1",
                [&id],
            )?;
            conn.execute(
                "DELETE FROM sync_outbox WHERE entity_type = 'item' AND entity_id IN
                (SELECT id FROM items WHERE vault_id = ?1)",
                [&id],
            )?;
            conn.execute("DELETE FROM vaults WHERE id = ?1", [&id])?;
            record_tombstones(conn, true, vec![id])?;
        }
        StructureChange::DeleteFolder { id } => {
            conn.execute("DELETE FROM folders WHERE id = ?1", [&id])?;
            record_tombstones(conn, false, vec![id])?;
        }
    }
    Ok(())
}

pub(crate) fn purge_items(path: &Path, ids: &[String]) -> Result<(), VaultReadError> {
    write_transaction(path, |txn| {
        for id in ids {
            txn.execute("INSERT OR IGNORE INTO purged_items(id) VALUES (?1)", [id])?;
            txn.execute(
                "DELETE FROM sync_outbox WHERE entity_type = 'item' AND entity_id = ?1",
                [id],
            )?;
            txn.execute("DELETE FROM items WHERE id = ?1", [id])?;
        }
        Ok(())
    })
}

pub struct VaultItemEnvelope {
    pub revision: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub json: Zeroizing<Vec<u8>>,
}

#[derive(Deserialize)]
struct EncryptedBox {
    #[serde(default = "box_version")]
    v: u32,
    alg: String,
    n: String,
    c: String,
    t: String,
}

fn box_version() -> u32 {
    1
}

fn open_box(encoded: &str, key: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultReadError> {
    let envelope: EncryptedBox =
        serde_json::from_str(encoded).map_err(|_| VaultReadError::InvalidBox)?;
    if envelope.v != 1 {
        return Err(VaultReadError::InvalidBox);
    }
    let algorithm = match envelope.alg.as_str() {
        "xchacha20-poly1305" => AeadAlgorithm::XChaCha20Poly1305,
        "aes-256-gcm" => AeadAlgorithm::Aes256Gcm,
        _ => return Err(VaultReadError::InvalidBox),
    };
    let decode = |s: &str| STANDARD.decode(s).map_err(|_| VaultReadError::InvalidBox);
    let nonce = decode(&envelope.n)?;
    let mut data = Zeroizing::new(decode(&envelope.c)?);
    let tag = decode(&envelope.t)?;
    crypto::open(algorithm, key, &nonce, aad, &mut data, &tag).map_err(|err| match err {
        crypto::CryptoError::InvalidInput => VaultReadError::InvalidBox,
        crypto::CryptoError::AuthenticationFailed => VaultReadError::AuthenticationFailed,
    })?;
    Ok(data)
}

impl SqliteVaultReader {
    /// Never creates, migrates or modifies the provided database.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, VaultReadError> {
        Ok(Self(open_v4(
            path.as_ref(),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?))
    }

    /// Returns the authenticated item envelope without rewriting or normalizing its JSON.
    /// The caller supplies the already authenticated 32-byte vault key.
    pub fn read_item(
        &self,
        vault_id: &str,
        item_id: &str,
        vault_key: &[u8; 32],
    ) -> Result<Option<VaultItemEnvelope>, VaultReadError> {
        let row = self.0.query_row(
            "SELECT encrypted_item_key, encrypted_payload, aad_version, revision, created_at, updated_at
             FROM items WHERE vault_id = ?1 AND id = ?2",
            (vault_id, item_id),
            |row| Ok((
                row.get::<_, String>(0)?, row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?, row.get(3)?, row.get(4)?, row.get(5)?,
            )),
        ).optional()?;
        let Some((item_key, payload, aad_version, revision, created_at, updated_at)) = row else {
            return Ok(None);
        };
        if aad_version != 2 {
            return Err(VaultReadError::InvalidBox);
        }
        let key_aad = crate::item_seal::item_key_aad(vault_id, item_id);
        let key = open_box(&item_key, vault_key, key_aad.as_bytes())?;
        let payload_aad = crate::item_seal::item_payload_aad(vault_id, item_id);
        let json = open_box(&payload, &key, payload_aad.as_bytes())?;
        Ok(Some(VaultItemEnvelope {
            revision,
            created_at,
            updated_at,
            json,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn erase_rolls_back_earlier_table_deletes_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("erase.db");
        prepare_schema(&path).unwrap();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "
            INSERT INTO local_meta VALUES ('keep','value');
            INSERT INTO vaults VALUES ('vault','name','wrapped',1,1,10,10);
            CREATE TRIGGER fail_erase BEFORE DELETE ON local_meta
            BEGIN SELECT RAISE(ABORT, 'fixture rollback'); END;
        ",
        )
        .unwrap();
        assert!(erase_local_data(&path).is_err());
        assert_eq!(read_contents(&path).unwrap()["vaults"][0]["id"], "vault");
        assert_eq!(read_metadata(&path, Some("keep")).unwrap()["keep"], "value");
        conn.execute_batch("DROP TRIGGER fail_erase").unwrap();
        erase_local_data(&path).unwrap();
        assert_eq!(
            read_contents(&path).unwrap(),
            json!({"vaults":[],"folders":[],"items":[]})
        );
        assert!(read_metadata(&path, None).unwrap().is_empty());
    }

    #[test]
    fn upgrades_v2_and_v3_without_losing_data() {
        for version in [2, 3] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("legacy.db");
            let db = Connection::open(&path).unwrap();
            db.execute_batch(include_str!("sqlite_schema/v2.sql"))
                .unwrap();
            if version == 3 {
                db.execute_batch(include_str!("sqlite_schema/v3.sql"))
                    .unwrap();
            }
            db.execute_batch("
                INSERT INTO local_meta VALUES ('preferred_unlock_method','pin'), ('pin_wrapped_user_key','obsolete'), ('keep','value');
                INSERT INTO vaults VALUES ('vault','name','wrapped',1,1,10,10);
                INSERT INTO items VALUES ('item','vault','wrapped','cipher',2,7,10,20);
                INSERT INTO sync_outbox(entity_type, entity_id, operation, base_revision, queued_at)
                    VALUES ('item','item','UPSERT',7,20);
            ").unwrap();
            if version == 3 {
                db.execute_batch(
                    "INSERT INTO folders VALUES ('old-folder','vault',NULL,'cipher',10);",
                )
                .unwrap();
            }
            db.pragma_update(None, "user_version", version).unwrap();
            drop(db);
            prepare_schema(&path).unwrap();
            prepare_schema(&path).unwrap();
            let db = open_v4(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            let meta = |key| {
                db.query_row("SELECT value FROM local_meta WHERE key = ?1", [key], |r| {
                    r.get::<_, String>(0)
                })
                .optional()
                .unwrap()
            };
            assert_eq!(meta("preferred_unlock_method").as_deref(), Some("password"));
            assert_eq!(meta("keep").as_deref(), Some("value"));
            assert_eq!(meta("pin_wrapped_user_key"), None);
            assert_eq!(list_items(&path).unwrap()[0]["encrypted_payload"], "cipher");
            let count = |sql| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
            assert_eq!(
                count("SELECT count(*) FROM sync_outbox WHERE base_revision = 7"),
                1
            );
            assert_eq!(
                count("SELECT count(*) FROM folders"),
                if version == 3 { 1 } else { 0 }
            );
            assert_eq!(count("SELECT count(*) FROM purged_items"), 0);
        }
    }

    #[test]
    fn failed_migration_rolls_back_and_unknown_databases_are_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("preserved.db");
        let db = Connection::open(&path).unwrap();
        // Missing required v2 tables causes failure after the v4 DDL and PIN cleanup.
        db.execute_batch(
            "CREATE TABLE local_meta(key TEXT, value TEXT);
            INSERT INTO local_meta VALUES ('pin_wrapped_user_key','keep');
            PRAGMA user_version = 2;",
        )
        .unwrap();
        assert!(matches!(
            prepare_schema(&path),
            Err(VaultReadError::UnrecognizedSchema)
        ));
        let version = || {
            db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap()
        };
        assert_eq!(version(), 2);
        assert_eq!(
            db.query_row("SELECT value FROM local_meta", [], |r| r
                .get::<_, String>(0))
                .unwrap(),
            "keep"
        );
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name IN ('folders','purged_items')",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        for ignored in [0, 1, 5] {
            db.pragma_update(None, "user_version", ignored).unwrap();
            assert!(prepare_schema(&path).is_err());
            assert_eq!(version(), ignored);
        }
    }

    fn seal_box(key: &[u8], aad: &[u8], bytes: &[u8], nonce_byte: u8) -> String {
        let nonce = [nonce_byte; 24];
        let mut data = bytes.to_vec();
        let tag = crypto::seal(
            AeadAlgorithm::XChaCha20Poly1305,
            key,
            &nonce,
            aad,
            &mut data,
        )
        .unwrap();
        json!({
            "v": 1, "alg": "xchacha20-poly1305",
            "n": STANDARD.encode(nonce), "c": STANDARD.encode(data), "t": STANDARD.encode(tag),
        })
        .to_string()
    }

    #[test]
    fn schema_four_reader_authenticates_vault_and_item_binding() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("test-vault.db");
        let db = Connection::open(&file).unwrap();
        db.execute_batch(
            "PRAGMA user_version=4;
            CREATE TABLE items (id TEXT PRIMARY KEY, vault_id TEXT, encrypted_item_key TEXT,
                encrypted_payload TEXT, aad_version INTEGER, revision INTEGER,
                created_at INTEGER, updated_at INTEGER);",
        )
        .unwrap();
        let vault_key = [0x72; 32];
        let dek = [0x2e; 32];
        let plain = br#"{"type":0,"payload":{"title":"fixture"}}"#;
        let wrapped = seal_box(&vault_key, b"safecode:v2:item_key:vault:item", &dek, 1);
        let cipher = seal_box(&dek, b"safecode:v2:item_payload:vault:item", plain, 2);
        db.execute(
            "INSERT INTO items VALUES ('item','vault',?1,?2,2,3,100,200)",
            (wrapped, cipher),
        )
        .unwrap();
        let reader = SqliteVaultReader::open(&file).unwrap();
        let item = reader
            .read_item("vault", "item", &vault_key)
            .unwrap()
            .unwrap();
        assert_eq!(item.json.as_slice(), plain);
        assert_eq!(
            (item.revision, item.created_at, item.updated_at),
            (3, 100, 200)
        );
        assert!(reader
            .read_item("vault", "missing", &vault_key)
            .unwrap()
            .is_none());
        assert!(matches!(
            reader.read_item("vault", "item", &[0; 32]),
            Err(VaultReadError::AuthenticationFailed)
        ));
        drop(reader);
        db.execute(
            "INSERT INTO items VALUES ('bad','vault','bad', X'FF',2,3,100,200)",
            [],
        )
        .unwrap();
        let rows = list_items(&file).unwrap();
        assert_eq!(rows.len(), 2);
        let bad = rows.iter().find(|row| row["id"] == "bad").unwrap();
        assert_eq!(bad["encrypted_payload"], Value::Null);
        assert!(rows
            .iter()
            .any(|row| row["id"] == "item" && row["encrypted_payload"].is_string()));
        db.pragma_update(None, "user_version", 3).unwrap();
        assert!(matches!(
            SqliteVaultReader::open(&file),
            Err(VaultReadError::Schema(3))
        ));
    }
}
