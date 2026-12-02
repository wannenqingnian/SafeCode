import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:path/path.dart' as p;
import 'package:sqflite/sqflite.dart';

import '../crypto/rust_argon2_ffi.dart';

part 'beta_vault_database.dart';

/// 本地 SQLite 加密保险库数据库管理（v3：最小化明文元数据 + 文件夹 + 加密附件 + 同步队列表）
class VaultDatabase {
  VaultDatabase({
    this.customPath,
    this.databaseFactoryOverride,
    this.useRustItems = false,
  });

  static const int schemaVersion = 4;
  static const String defaultFileName = 'safecode_vault.db';

  final String? customPath;
  final DatabaseFactory? databaseFactoryOverride;
  final bool useRustItems;

  Database? _db;
  Future<Database>? _opening;
  Future<void> _pendingRustItems = Future<void>.value();

  Future<Object?> _rustItems(String path, int operation, Object? request) {
    return _withRust(() => _runRustItems(path, operation, request));
  }

  Future<T> _withRust<T>(Future<T> Function() run) {
    final db = _db;
    return _queueRustItems(() async {
      if (db is _BetaVaultDatabase) await db._closeConnection();
      return run();
    });
  }

  Future<T> _queueRustItems<T>(Future<T> Function() run) {
    final next = _pendingRustItems.then(
      (_) => run(),
    );
    _pendingRustItems = next.then<void>((_) {}, onError: (Object _, StackTrace _) {});
    return next;
  }

  static Future<Object?> _runRustItems(
    String path,
    int operation,
    Object? request,
    [Uint8List? blob]
  ) => Isolate.run(
    () => RustVaultCrypto.open().sqliteItems(path, operation, request, blob: blob),
  );

  Future<T> rustItemTransaction<T>(
    Database db,
    Future<T> Function(RustItemTransaction) run,
  ) => _withRust(() async {
    final id = await _runRustItems(db.path, 4, null) as int;
    try {
      final result = await run(RustItemTransaction._(id));
      await _runRustItems('', 8, [id, true]);
      return result;
    } catch (_) {
      await _runRustItems('', 8, [id, false]);
      rethrow;
    }
  });

  Future<List<Map<String, Object?>>> readItemRows(Database db) async {
    if (!useRustItems) return db.query('items');
    final rows = await _rustItems(db.path, 0, null) as List;
    return rows.cast<Map<String, Object?>>();
  }

  Future<({List<Map<String, Object?>> vaults, List<Map<String, Object?>> folders,
      List<Map<String, Object?>> items})> readContents(Database db) async {
    if (!useRustItems) {
      return db.readTransaction((txn) async => (
        vaults: await txn.query('vaults'),
        folders: await txn.query('folders'),
        items: await txn.query('items'),
      ));
    }
    final snapshot = await _rustItems(db.path, 14, null) as Map;
    List<Map<String, Object?>> rows(String table) =>
        (snapshot[table] as List).cast<Map<String, Object?>>();
    return (vaults: rows('vaults'), folders: rows('folders'), items: rows('items'));
  }

  Future<Map<String, String>> readMetadata(DatabaseExecutor db, {String? key}) async {
    if (useRustItems && db is Database) {
      return (await _rustItems(db.path, 15, key) as Map).cast<String, String>();
    }
    final rows = await db.query('local_meta',
      where: key == null ? null : 'key = ?', whereArgs: key == null ? null : [key]);
    return {for (final row in rows) row['key'] as String: row['value'] as String};
  }

  Future<void> writeMetadata(Database db, String key, String? value) async {
    if (useRustItems) {
      await _rustItems(db.path, 16, [key, value]);
    } else if (value == null) {
      await db.delete('local_meta', where: 'key = ?', whereArgs: [key]);
    } else {
      await db.insert('local_meta', {'key': key, 'value': value},
        conflictAlgorithm: ConflictAlgorithm.replace);
    }
  }

  Future<bool> compareAndWriteRustMetadata(
    Database db, String key, String? expected, String value,
  ) async => await _rustItems(db.path, 21, [key, expected, value]) as bool;

  Future<void> insertVault(Database db, Map<String, Object?> row) async {
    if (useRustItems) {
      await rustItemTransaction(db, (txn) => txn.writeVault(row));
    } else {
      await db.insert('vaults', row);
    }
  }

  Future<void> insertFolder(Database db, Map<String, Object?> row) async {
    if (useRustItems) {
      await rustItemTransaction(db, (txn) => txn.writeFolder(row));
    } else {
      await db.insert('folders', row);
    }
  }

  Future<void> commitKeyMetadata(
    Database db, {
    required Map<String, String?> expected,
    required Map<String, String> updates,
    Map<String, Object?>? initialVault,
  }) async {
    if (useRustItems) {
      await _rustItems(db.path, 20, {
        'expected': expected, 'updates': updates, 'vault': initialVault,
      });
      return;
    }
    await db.transaction((txn) async {
      final current = await readMetadata(txn);
      for (final entry in expected.entries) {
        if (current[entry.key] != entry.value) {
          throw StateError('保险库密钥已被其他操作修改，请重试');
        }
      }
      for (final entry in updates.entries) {
        await txn.insert('local_meta', {'key': entry.key, 'value': entry.value},
          conflictAlgorithm: ConflictAlgorithm.replace);
      }
      if (initialVault != null) await txn.insert('vaults', initialVault);
    });
  }

  Future<Set<String>> readPurgedIds(Database db) async {
    if (useRustItems) {
      return (await _rustItems(db.path, 17, null) as List).cast<String>().toSet();
    }
    final rows = await db.query('purged_items', columns: ['id']);
    return {for (final row in rows) row['id'] as String};
  }

  Future<int> incrementUnlockFailures(Database db) async {
    if (useRustItems) return await _rustItems(db.path, 19, null) as int;
    const key = 'failed_unlock_count';
    return db.transaction((txn) async {
      final previous = (await readMetadata(txn, key: key))[key];
      final next = (int.tryParse(previous ?? '') ?? 0) + 1;
      await txn.insert('local_meta', {'key': key, 'value': '$next'},
        conflictAlgorithm: ConflictAlgorithm.replace);
      return next;
    });
  }

  Future<void> eraseContents(Database db) async {
    if (useRustItems) {
      await _rustItems(db.path, 18, null);
    } else {
      await db.transaction((txn) async {
        for (final table in [
          'attachments', 'items', 'folders', 'vaults', 'sync_outbox',
          'purged_items', 'local_meta',
        ]) {
          await txn.delete(table);
        }
      });
    }
  }

  Future<void> writeRustItem(Database db, Map<String, Object?> row) async {
    await _rustItems(db.path, 1, [
      row,
      DateTime.now().toUtc().millisecondsSinceEpoch,
    ]);
  }

  Future<void> purgeRustItems(Database db, List<String> ids) async {
    await _rustItems(db.path, 2, ids);
  }

  Future<({String vaultId, String itemId, String encryptedKey, Uint8List blob})?>
      readAttachment(Database db, String id) async {
    if (!useRustItems) {
      final rows = await db.query('attachments',
        columns: ['vault_id', 'item_id', 'encrypted_key', 'encrypted_blob'],
        where: 'id = ?', whereArgs: [id], limit: 1);
      if (rows.isEmpty) return null;
      final row = rows.first;
      return (
        vaultId: row['vault_id'] as String,
        itemId: row['item_id'] as String,
        encryptedKey: row['encrypted_key'] as String,
        blob: row['encrypted_blob'] as Uint8List,
      );
    }
    final bytes = await _rustItems(db.path, 9, id) as Uint8List?;
    if (bytes == null) return null;
    final frame = ByteData.sublistView(bytes);
    var offset = 0;
    String readField() {
      if (bytes.length - offset < 4) throw const FormatException('附件数据头无效');
      final length = frame.getUint32(offset, Endian.little);
      offset += 4;
      if (bytes.length - offset < length) throw const FormatException('附件数据头无效');
      final text = utf8.decode(Uint8List.sublistView(bytes, offset, offset + length));
      offset += length;
      return text;
    }
    final vaultId = readField();
    final itemId = readField();
    final encryptedKey = readField();
    return (vaultId: vaultId, itemId: itemId, encryptedKey: encryptedKey,
        blob: Uint8List.sublistView(bytes, offset));
  }

  Future<bool> hasAttachment(Database db, String id) async {
    if (useRustItems) return await _rustItems(db.path, 10, id) as bool;
    final rows = await db.query('attachments', columns: ['id'],
      where: 'id = ?', whereArgs: [id], limit: 1);
    return rows.isNotEmpty;
  }

  Future<Database> open() async {
    if (_db != null && _db!.isOpen) return _db!;
    final opening = _opening;
    if (opening != null) return opening;
    final next = _open();
    _opening = next;
    try {
      return await next;
    } finally {
      _opening = null;
    }
  }

  Future<Database> _open() async {

    final factory = databaseFactoryOverride ?? databaseFactory;
    final dbPath = customPath ??
        p.join(await factory.getDatabasesPath(), defaultFileName);

    if (useRustItems) {
      await Directory(p.dirname(dbPath)).create(recursive: true);
      await _rustItems(dbPath, 3, null);
      return _db = _BetaVaultDatabase(this, factory, dbPath);
    }

    _db = await factory.openDatabase(
      dbPath,
      options: OpenDatabaseOptions(
        version: schemaVersion,
        onConfigure: _configure,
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
            await db.delete('local_meta', where: 'key = ?', whereArgs: ['pin_wrapped_user_key']);
            await db.update('local_meta', {'value': 'password'},
                where: 'key = ? AND value = ?', whereArgs: ['preferred_unlock_method', 'pin']);
          }
        },
      ),
    );
    return _db!;
  }

  static Future<void> _configure(Database db) async {
    await db.execute('PRAGMA foreign_keys = ON;');
    await db.execute('PRAGMA secure_delete = ON;');
  }

  Future<void> close() async {
    final db = _db ?? await _opening;
    if (db != null && db.isOpen) {
      await db.close();
    }
    if (identical(_db, db)) _db = null;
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

class RustItemTransaction {
  RustItemTransaction._(this._id);

  final int _id;

  Future<void> writeItem(Map<String, Object?> row) async {
    await VaultDatabase._runRustItems('', 5, [
      _id, row, DateTime.now().toUtc().millisecondsSinceEpoch,
    ]);
  }

  Future<void> writeAttachment(Map<String, Object?> row, {bool replace = false}) async {
    final metadata = Map.of(row);
    final blob = metadata.remove('encrypted_blob') as Uint8List;
    await VaultDatabase._runRustItems(jsonEncode([_id, metadata, replace]), 6, null, blob);
  }

  Future<void> deleteAttachment(String itemId, String attachmentId) async {
    await VaultDatabase._runRustItems('', 7, [_id, itemId, attachmentId]);
  }

  Future<void> writeVault(Map<String, Object?> row) async {
    await VaultDatabase._runRustItems('', 11, [_id, row]);
  }

  Future<void> writeFolder(Map<String, Object?> row) async {
    await VaultDatabase._runRustItems('', 12, [_id, row]);
  }

  Future<void> writeStructure(String kind, Map<String, Object?> fields) async {
    await VaultDatabase._runRustItems('', 13, [_id, {'kind': kind, ...fields}]);
  }

  Future<void> writeImportedItem(
    Map<String, Object?> row,
    List<Map<String, Object?>> attachments,
  ) async {
    await writeItem(row);
    for (final attachment in attachments) {
      await writeAttachment(attachment, replace: true);
    }
  }
}
