import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:sqflite/sqflite.dart';

import '../vault/vault_database.dart';
import 'sync_client.dart';

class SyncConfigStore {
  SyncConfigStore(this._database);

  static const _key = 'cloud_sync_config_v1';
  static const _migrated = 'secure_storage_v1';
  static const _storage = FlutterSecureStorage(
    mOptions: MacOsOptions(usesDataProtectionKeychain: false),
    iOptions: IOSOptions(accessibility: KeychainAccessibility.unlocked_this_device),
  );
  final VaultDatabase _database;

  Future<SyncConfig?> load() async {
    final db = await _database.open();
    final rows = await db.query(
      'local_meta',
      where: 'key = ?',
      whereArgs: [_key],
      limit: 1,
    );
    if (rows.isEmpty) return null;
    final raw = rows.single['value'] as String;
    if (raw == _migrated) {
      final secured = await _storage.read(key: _key);
      if (secured == null) throw StateError('无法读取系统安全存储中的同步配置');
      return _decode(secured);
    }
    final legacy = _decode(raw);
    await save(legacy);
    return legacy;
  }

  SyncConfig _decode(String raw) =>
      SyncConfig.fromJson(jsonDecode(raw) as Map<String, dynamic>);

  Future<void> save(SyncConfig config) async {
    final db = await _database.open();
    await _storage.write(key: _key, value: jsonEncode(config.toJson()));
    await db.insert(
      'local_meta',
      {'key': _key, 'value': _migrated},
      conflictAlgorithm: ConflictAlgorithm.replace,
    );
  }

  Future<void> clear() => _storage.delete(key: _key);
}
