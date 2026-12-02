CREATE TABLE IF NOT EXISTS folders (
    id TEXT PRIMARY KEY NOT NULL,
    vault_id TEXT NOT NULL,
    parent_id TEXT,
    encrypted_name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (vault_id) REFERENCES vaults(id) ON DELETE CASCADE
  );

CREATE TABLE IF NOT EXISTS attachments (
    id TEXT PRIMARY KEY NOT NULL,
    vault_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    encrypted_key TEXT NOT NULL,
    encrypted_meta TEXT NOT NULL,
    encrypted_blob BLOB NOT NULL,
    ciphertext_sha256 TEXT NOT NULL,
    byte_size INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (vault_id) REFERENCES vaults(id) ON DELETE CASCADE,
    FOREIGN KEY (item_id) REFERENCES items(id) ON DELETE CASCADE
  );

CREATE INDEX IF NOT EXISTS idx_attachments_item ON attachments(item_id);
