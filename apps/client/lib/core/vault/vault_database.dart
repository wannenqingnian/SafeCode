import 'package:path/path.dart' as p;
import 'package:sqflite/sqflite.dart';

/// 本地 SQLite 加密保险库数据库管理（v3：最小化明文元数据 + 文件夹 + 加密附件 + 同步队列表）
class VaultDatabase {
  VaultDatabase({
    this.customPath,
    this.databaseFactoryOverride,
  });

  static const int schemaVersion = 4;
  static const String defaultFileName = 'safecode_vault.db';

  final String? customPath;
  final DatabaseFactory? databaseFactoryOverride;

  Database? _db;

  Future<Database> open() async {
    if (_db != null && _db!.isOpen) return _db!;

    final factory = databaseFactoryOverride ?? databaseFactory;
    final dbPath = customPath ??
        p.join(await factory.getDatabasesPath(), defaultFileName);

    _db = await factory.openDatabase(
      dbPath,
      options: OpenDatabaseOptions(
        version: schemaVersion,
        onConfigure: (db) async {
          await db.execute('PRAGMA foreign_keys = ON;');
        },
        onCreate: (db, version) async {
          await _createSchemaV3(db);
          await _createPurgedItems(db);
        },
        onUpgrade: (db, oldVersion, newVersion) async {
          if (oldVersion < 2) {
            await db.execute('DROP TABLE IF EXISTS sync_outbox;');
            await db.execute('DROP TABLE IF EXISTS items;');
            await db.execute('DROP TABLE IF EXISTS folders;');
            await db.execute('DROP TABLE IF EXISTS attachments;');
            await db.execute('DROP TABLE IF EXISTS vaults;');
            await db.execute('DROP TABLE IF EXISTS local_meta;');
            await _createSchemaV3(db);
          } else if (oldVersion == 2) {
            await _createFoldersAndAttachments(db);
          }
          if (oldVersion < 4) {
            await _createPurgedItems(db);
            await db.execute('PRAGMA secure_delete = ON;');
            await db.delete('local_meta', where: 'key = ?', whereArgs: ['pin_wrapped_user_key']);
            await db.update('local_meta', {'value': 'password'},
                where: 'key = ? AND value = ?', whereArgs: ['preferred_unlock_method', 'pin']);
          }
        },
      ),
    );
    return _db!;
  }

  Future<void> close() async {
    final db = _db;
    _db = null;
    if (db != null && db.isOpen) {
      await db.close();
    }
  }

  Future<void> _createPurgedItems(Database db) => db.execute('''
    CREATE TABLE purged_items (id TEXT PRIMARY KEY NOT NULL);
  ''');

  Future<void> _createSchemaV3(Database db) async {
    await db.execute('''
      CREATE TABLE local_meta (
        key TEXT PRIMARY KEY NOT NULL,
        value TEXT NOT NULL
      );
    ''');

    await db.execute('''
      CREATE TABLE vaults (
        id TEXT PRIMARY KEY NOT NULL,
        encrypted_name TEXT NOT NULL,
        encrypted_vault_key TEXT NOT NULL,
        key_version INTEGER NOT NULL DEFAULT 1,
        is_default INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
    ''');

    await db.execute('''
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
    ''');

    await db.execute(
      'CREATE INDEX idx_items_vault_updated ON items(vault_id, updated_at DESC);',
    );

    await db.execute('''
      CREATE TABLE sync_outbox (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        entity_type TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        operation TEXT NOT NULL,
        base_revision INTEGER NOT NULL,
        queued_at INTEGER NOT NULL
      );
    ''');

    await _createFoldersAndAttachments(db);
  }

  Future<void> _createFoldersAndAttachments(Database db) async {
    await db.execute('''
      CREATE TABLE IF NOT EXISTS folders (
        id TEXT PRIMARY KEY NOT NULL,
        vault_id TEXT NOT NULL,
        parent_id TEXT,
        encrypted_name TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        FOREIGN KEY (vault_id) REFERENCES vaults(id) ON DELETE CASCADE
      );
    ''');

    await db.execute('''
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
    ''');

    await db.execute(
      'CREATE INDEX IF NOT EXISTS idx_attachments_item ON attachments(item_id);',
    );
  }
}
