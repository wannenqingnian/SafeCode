CREATE TABLE local_meta (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
  );

CREATE TABLE vaults (
    id TEXT PRIMARY KEY NOT NULL,
    encrypted_name TEXT NOT NULL,
    encrypted_vault_key TEXT NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    is_default INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );

CREATE TABLE items (
    id TEXT PRIMARY KEY NOT NULL,
    vault_id TEXT NOT NULL,
    encrypted_item_key TEXT NOT NULL,
    encrypted_payload TEXT NOT NULL,
    aad_version INTEGER NOT NULL DEFAULT 2,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (vault_id) REFERENCES vaults(id) ON DELETE CASCADE
  );

CREATE INDEX idx_items_vault_updated ON items(vault_id, updated_at DESC);

CREATE TABLE sync_outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    base_revision INTEGER NOT NULL,
    queued_at INTEGER NOT NULL
  );
