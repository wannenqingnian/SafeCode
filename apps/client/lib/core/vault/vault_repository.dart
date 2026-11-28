import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as crypto_lib;
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:sqflite/sqflite.dart';
import 'package:uuid/uuid.dart';

import '../crypto/crypto_engine.dart';
import '../crypto/crypto_models.dart';
import 'vault_database.dart';
import 'vault_models.dart';

class ImportCancelledException implements Exception {
  const ImportCancelledException();
  @override
  String toString() => '导入已取消，所有变更已回滚';
}

/// 零知识本地加密保险库仓库（v3：多保险库、文件夹、标签、加密附件、密码轮换、恢复码恢复、原子批量导入）
class VaultRepository {
  VaultRepository({
    required this.database,
    required this.crypto,
  });

  final VaultDatabase database;
  final CryptoEngine crypto;
  final Uuid _uuid = const Uuid();

  static const int maxAttachmentBytes = 50 * 1024 * 1024; // 50 MiB

  static const _metaKdfParams = 'kdf_params';
  static const _metaWrappedUserKey = 'wrapped_user_key';
  static const _metaRecoveryWrappedUserKey = 'recovery_wrapped_user_key';
  static const _metaAuthKeyCheck = 'auth_key_sha256';
  static const _metaIdentityPublicKeys = 'identity_public_keys';
  static const _metaWrappedIdentityPrivateKeys = 'wrapped_identity_private_keys';
  static const _metaPreferredUnlockMethod = 'preferred_unlock_method';
  static const _metaRecentTemplates = 'recent_templates';
  static const _metaPinWrappedUserKey = 'pin_wrapped_user_key';
  static const _metaFailedUnlockCount = 'failed_unlock_count';
  static const _metaRecentlyViewedIds = 'recently_viewed_ids';
  static const _metaWrappedCloudSyncKey = 'wrapped_cloud_sync_key';

  Uint8List? _userKey;
  String? _sessionMasterPassword;
  final Map<String, Uint8List> _vaultKeys = {};
  final List<VaultSummary> _vaults = [];
  final Map<String, VaultFolder> _foldersById = {};
  final Map<String, VaultItem> _itemsById = {};
  final List<String> _corruptedItemIds = [];

  bool get isUnlocked => _userKey != null;

  /// 当前会话通过主密码解锁/初始化时保留的内存口令（锁定时自动清除，仅用于跨设备云同步密钥封装）
  String? get sessionMasterPassword => _sessionMasterPassword;

  List<VaultSummary> get vaults => List.unmodifiable(_vaults);

  List<VaultFolder> listFolders({String? vaultId}) {
    _assertUnlocked();
    final list = _foldersById.values
        .where((f) => vaultId == null || f.vaultId == vaultId)
        .toList();
    list.sort((a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()));
    return list;
  }

  /// 解锁时因密文损坏或认证失败而被跳过的条目 ID 列表
  List<String> get corruptedItemIds => List.unmodifiable(_corruptedItemIds);

  VaultSummary? get defaultVault => _vaults.isEmpty
      ? null
      : _vaults.firstWhere((v) => v.isDefault, orElse: () => _vaults.first);

  Future<bool> isInitialized() async {
    final db = await database.open();
    final rows = await db.query(
      'local_meta',
      where: 'key = ?',
      whereArgs: [_metaWrappedUserKey],
      limit: 1,
    );
    return rows.isNotEmpty;
  }

  /// 读取上次记住的解锁方式（'password' 或 'biometric'）
  Future<String> getPreferredUnlockMethod() async {
    final db = await database.open();
    final rows = await db.query(
      'local_meta',
      where: 'key = ?',
      whereArgs: [_metaPreferredUnlockMethod],
      limit: 1,
    );
    if (rows.isEmpty) return 'password';
    return (rows.first['value'] as String?) ?? 'password';
  }

  /// 持久化记住用户上次使用的解锁方式
  Future<void> setPreferredUnlockMethod(String method) async {
    final db = await database.open();
    await db.insert(
      'local_meta',
      {'key': _metaPreferredUnlockMethod, 'value': method},
      conflictAlgorithm: ConflictAlgorithm.replace,
    );
  }

  /// 读取最近使用的模板 ID 列表（用于选择模板弹窗顶部 MRU 置顶）
  Future<List<String>> getRecentTemplateIds() async {
    final db = await database.open();
    final rows = await db.query(
      'local_meta',
      where: 'key = ?',
      whereArgs: [_metaRecentTemplates],
      limit: 1,
    );
    if (rows.isEmpty) return const [];
    try {
      final list = jsonDecode(rows.first['value'] as String) as List<dynamic>;
      return list.map((e) => e.toString()).toList();
    } catch (_) {
      return const [];
    }
  }

  Future<void> recordRecentTemplate(String templateId) async {
    final current = await getRecentTemplateIds();
    final updated = [templateId, ...current.where((id) => id != templateId)]
        .take(5)
        .toList();
    final db = await database.open();
    await db.insert(
      'local_meta',
      {'key': _metaRecentTemplates, 'value': jsonEncode(updated)},
      conflictAlgorithm: ConflictAlgorithm.replace,
    );
  }

  /// 是否已启用 PIN 码解锁
  Future<bool> hasPinUnlock() async {
    final db = await database.open();
    final rows = await db.query(
      'local_meta',
      where: 'key = ?',
      whereArgs: [_metaPinWrappedUserKey],
      limit: 1,
    );
    return rows.isNotEmpty;
  }

  /// 设置 4~8 位 PIN 码解锁（PBKDF2-HMAC-SHA256 100,000 次迭代封装 UserKey，不存明文 PIN）
  Future<void> setPinUnlock(String pin) async {
    _assertUnlocked();
    final clean = pin.trim();
    if (!RegExp(r'^\d{4,8}$').hasMatch(clean)) {
      throw const FormatException('PIN 码必须为 4 到 8 位数字');
    }
    final salt = crypto.generateRandomBytes(32);
    final pinKey = await _derivePinKey(clean, salt);
    try {
      final wrapped = await crypto.wrapKey(
        targetKey: _userKey!,
        wrappingKey: pinKey,
        aad: _aad('pin_wrap:v1'),
      );
      final db = await database.open();
      await db.insert(
        'local_meta',
        {
          'key': _metaPinWrappedUserKey,
          'value': jsonEncode({
            'salt': base64Encode(salt),
            'box': wrapped.toJson(),
          }),
        },
        conflictAlgorithm: ConflictAlgorithm.replace,
      );
    } finally {
      crypto.zeroize(pinKey);
    }
  }

  Future<void> clearPinUnlock() async {
    final db = await database.open();
    await db.delete(
      'local_meta',
      where: 'key = ?',
      whereArgs: [_metaPinWrappedUserKey],
    );
  }

  Future<void> unlockWithPin(String pin) async {
    final db = await database.open();
    final rows = await db.query(
      'local_meta',
      where: 'key = ?',
      whereArgs: [_metaPinWrappedUserKey],
      limit: 1,
    );
    if (rows.isEmpty) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidPassword,
        '尚未设置 PIN 码解锁',
      );
    }
    final decoded =
        jsonDecode(rows.first['value'] as String) as Map<String, dynamic>;
    final salt = base64Decode(decoded['salt'] as String);
    final box = EncryptedBox.fromJson(decoded['box'] as Map<String, dynamic>);
    final pinKey = await _derivePinKey(pin.trim(), Uint8List.fromList(salt));
    Uint8List? unwrapped;
    try {
      unwrapped = await crypto.unwrapKey(
        wrappedKey: box,
        wrappingKey: pinKey,
        aad: _aad('pin_wrap:v1'),
      );
      await unlockWithUserKey(unwrapped);
    } catch (_) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidPassword,
        'PIN 码错误',
      );
    } finally {
      crypto.zeroize(pinKey);
      if (unwrapped != null) crypto.zeroize(unwrapped);
    }
  }

  Future<Uint8List> _derivePinKey(String pin, Uint8List salt) async {
    final pbkdf2 = crypto_lib.Pbkdf2(
      macAlgorithm: crypto_lib.Hmac.sha256(),
      iterations: 100000,
      bits: 256,
    );
    final secretKey = await pbkdf2.deriveKey(
      secretKey: crypto_lib.SecretKey(utf8.encode(pin)),
      nonce: salt,
    );
    return Uint8List.fromList(await secretKey.extractBytes());
  }

  /// 持久化错误解锁次数（用于数据自毁防暴力破解）
  Future<int> getFailedUnlockCount() async {
    final db = await database.open();
    final rows = await db.query(
      'local_meta',
      where: 'key = ?',
      whereArgs: [_metaFailedUnlockCount],
      limit: 1,
    );
    if (rows.isEmpty) return 0;
    return int.tryParse((rows.first['value'] as String?) ?? '0') ?? 0;
  }

  Future<int> incrementFailedUnlockCount() async {
    final next = (await getFailedUnlockCount()) + 1;
    final db = await database.open();
    await db.insert(
      'local_meta',
      {'key': _metaFailedUnlockCount, 'value': '$next'},
      conflictAlgorithm: ConflictAlgorithm.replace,
    );
    return next;
  }

  Future<void> resetFailedUnlockCount() async {
    final db = await database.open();
    await db.delete(
      'local_meta',
      where: 'key = ?',
      whereArgs: [_metaFailedUnlockCount],
    );
  }

  /// 彻底抹除本机所有保险库数据、附件与密钥（不影响云端同步数据）
  Future<void> eraseAllLocalData() async {
    lock();
    final db = await database.open();
    await db.transaction((txn) async {
      await txn.delete('attachments');
      await txn.delete('items');
      await txn.delete('folders');
      await txn.delete('vaults');
      await txn.delete('sync_outbox');
      await txn.delete('local_meta');
    });
  }

  /// 记录最近查看的条目 ID（用于侧边栏“历史记录”视图）
  Future<List<String>> getRecentlyViewedIds() async {
    final db = await database.open();
    final rows = await db.query(
      'local_meta',
      where: 'key = ?',
      whereArgs: [_metaRecentlyViewedIds],
      limit: 1,
    );
    if (rows.isEmpty) return const [];
    try {
      final list = jsonDecode(rows.first['value'] as String) as List<dynamic>;
      return list.map((e) => e.toString()).toList();
    } catch (_) {
      return const [];
    }
  }

  Future<List<String>> recordItemViewed(String itemId) async {
    final current = await getRecentlyViewedIds();
    final updated = [itemId, ...current.where((id) => id != itemId)]
        .take(50)
        .toList();
    final db = await database.open();
    await db.insert(
      'local_meta',
      {'key': _metaRecentlyViewedIds, 'value': jsonEncode(updated)},
      conflictAlgorithm: ConflictAlgorithm.replace,
    );
    return updated;
  }

  /// 切换条目的归档状态
  Future<void> toggleArchive(String itemId) async {
    _assertUnlocked();
    final item = _itemsById[itemId];
    if (item == null) return;
    await upsertItem(
      item.copyWith(
        payload: item.payload.copyWith(isArchived: !item.payload.isArchived),
      ),
    );
  }

  /// 切换单条密码是否允许参与系统自动填充
  Future<void> toggleAutofill(String itemId) async {
    _assertUnlocked();
    final item = _itemsById[itemId];
    if (item == null) return;
    await upsertItem(
      item.copyWith(
        payload: item.payload.copyWith(
          allowAutofill: !item.payload.allowAutofill,
        ),
      ),
    );
  }

  /// 执行一次本地自动加密备份（使用当前 UserKey 派生密钥加密，保留最近 5 份并轮转清理旧备份）
  Future<String> createAutoEncryptedBackup({Directory? targetDirOverride}) async {
    _assertUnlocked();
    final baseDir = targetDirOverride ??
        (await getExternalStorageDirectory() ??
            await getApplicationDocumentsDirectory());
    final backupDir = Directory(p.join(baseDir.path, 'SafeCodeAutoBackups'));
    if (!await backupDir.exists()) {
      await backupDir.create(recursive: true);
    }

    final items = listAllItems();
    final plain = Uint8List.fromList(
      utf8.encode(
        jsonEncode({
          'version': 1,
          'createdAt': DateTime.now().toUtc().toIso8601String(),
          'items': items
              .map((i) => {
                    'id': i.id,
                    'vaultId': i.vaultId,
                    'type': i.type.name,
                    'isFavorite': i.isFavorite,
                    'folderId': i.folderId,
                    'revision': i.revision,
                    'createdAt': i.createdAt.toUtc().toIso8601String(),
                    'updatedAt': i.updatedAt.toUtc().toIso8601String(),
                    'deletedAt': i.deletedAt?.toUtc().toIso8601String(),
                    'payload': i.payload.toJson(),
                  })
              .toList(),
        }),
      ),
    );

    final hkdf = crypto_lib.Hkdf(
      hmac: crypto_lib.Hmac.sha256(),
      outputLength: 32,
    );
    final derived = await hkdf.deriveKey(
      secretKey: crypto_lib.SecretKey(_userKey!),
      nonce: utf8.encode('safecode:autobackup-salt:v1'),
      info: utf8.encode('safecode:autobackup-key:v1'),
    );
    final backupKey = Uint8List.fromList(await derived.extractBytes());
    try {
      final box = await crypto.encrypt(
        plaintext: plain,
        key: backupKey,
        aad: _aad('auto_backup:v1'),
      );
      final ts = DateTime.now()
          .toLocal()
          .toIso8601String()
          .replaceAll(RegExp(r'[:.]'), '-');
      final file = File(p.join(backupDir.path, 'auto_backup_$ts.scbak'));
      await file.writeAsString(
        jsonEncode({'magic': 'SAFECODE_AUTOBACKUP_V1', 'box': box.toJson()}),
        flush: true,
      );

      // 轮转仅保留最新 5 份
      final existing = backupDir
          .listSync()
          .whereType<File>()
          .where((f) => f.path.endsWith('.scbak'))
          .toList()
        ..sort((a, b) => b.path.compareTo(a.path));
      if (existing.length > 5) {
        for (final old in existing.sublist(5)) {
          try {
            await old.delete();
          } catch (_) {}
        }
      }
      return file.path;
    } finally {
      crypto.zeroize(backupKey);
    }
  }

  Future<void> resetRecentTemplates() async {
    final db = await database.open();
    await db.delete(
      'local_meta',
      where: 'key = ?',
      whereArgs: [_metaRecentTemplates],
    );
  }

  /// 初始化全新零知识保险库
  Future<String> initializeNewVault({
    required String masterPassword,
    Uint8List? secretKey,
    String accountId = '',
    String defaultVaultName = '个人保险库',
    KdfParams? kdfParamsOverride,
    bool enforceMinKdfParams = true,
  }) async {
    if (masterPassword.length < 8) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidPassword,
        '主密码长度不能少于 8 位',
      );
    }

    final db = await database.open();
    final kdfParams = kdfParamsOverride ??
        KdfParams(
          memoryKiB: KdfParams.minProductionMemoryKiB,
          iterations: KdfParams.minProductionIterations,
          parallelism: 1,
          salt: crypto.generateRandomBytes(32),
        );

    final masterMaterial = await crypto.deriveMasterKeyMaterial(
      masterPassword: masterPassword,
      params: kdfParams,
      secretKey: secretKey,
      accountId: accountId,
      enforceMinParams: enforceMinKdfParams,
    );

    final userKey = crypto.generateRandomBytes(32);
    final recoveryKeyRaw = crypto.generateRandomBytes(32);
    final recoveryEncKey =
        await crypto.deriveRecoveryEncryptionKey(recoveryKeyRaw);
    final identityKeys = await crypto.generateIdentityKeyPair();
    final defaultVaultId = _uuid.v4();
    final defaultVaultKey = crypto.generateRandomBytes(32);
    final nowMs = DateTime.now().toUtc().millisecondsSinceEpoch;

    final identityPrivateBytes = Uint8List.fromList(
      utf8.encode(
        jsonEncode({
          'x25519': base64Encode(identityKeys.x25519PrivateKey),
          'ed25519': base64Encode(identityKeys.ed25519Seed),
        }),
      ),
    );

    try {
      final wrappedUserKey = await crypto.wrapKey(
        targetKey: userKey,
        wrappingKey: masterMaterial.masterEncryptionKey,
        aad: _aad('user_key'),
      );
      final recoveryWrappedUserKey = await crypto.wrapKey(
        targetKey: userKey,
        wrappingKey: recoveryEncKey,
        aad: _aad('recovery_user_key'),
      );
      final wrappedIdentityPrivate = await crypto.encrypt(
        plaintext: identityPrivateBytes,
        key: userKey,
        aad: _aad('identity_private_keys'),
      );
      final identityPublicJson = jsonEncode({
        'x25519': base64Encode(identityKeys.x25519PublicKey),
        'ed25519': base64Encode(identityKeys.ed25519PublicKey),
      });
      final authCheck = await crypto.sha256(masterMaterial.authKey);

      final wrappedVaultKey = await crypto.wrapKey(
        targetKey: defaultVaultKey,
        wrappingKey: userKey,
        aad: _aad('vault_key:$defaultVaultId'),
      );
      final encryptedVaultName = await crypto.encrypt(
        plaintext: Uint8List.fromList(utf8.encode(defaultVaultName)),
        key: defaultVaultKey,
        aad: _aad('vault_name:$defaultVaultId'),
      );

      await db.transaction((txn) async {
        Future<void> putMeta(String key, String value) => txn.insert(
              'local_meta',
              {'key': key, 'value': value},
              conflictAlgorithm: ConflictAlgorithm.replace,
            );

        await putMeta(_metaKdfParams, jsonEncode(kdfParams.toJson()));
        await putMeta(_metaWrappedUserKey, wrappedUserKey.toEncodedString());
        await putMeta(
          _metaRecoveryWrappedUserKey,
          recoveryWrappedUserKey.toEncodedString(),
        );
        await putMeta(_metaAuthKeyCheck, base64Encode(authCheck));
        await putMeta(_metaIdentityPublicKeys, identityPublicJson);
        await putMeta(
          _metaWrappedIdentityPrivateKeys,
          wrappedIdentityPrivate.toEncodedString(),
        );

        await txn.insert('vaults', {
          'id': defaultVaultId,
          'encrypted_name': encryptedVaultName.toEncodedString(),
          'encrypted_vault_key': wrappedVaultKey.toEncodedString(),
          'key_version': 1,
          'is_default': 1,
          'created_at': nowMs,
          'updated_at': nowMs,
        });
      });

      final recoveryCode = crypto.formatRecoveryKey(recoveryKeyRaw);

      lock();
      _userKey = Uint8List.fromList(userKey);
      _sessionMasterPassword = masterPassword;
      _vaultKeys[defaultVaultId] = Uint8List.fromList(defaultVaultKey);
      _vaults.add(
        VaultSummary(
          id: defaultVaultId,
          name: defaultVaultName,
          isDefault: true,
          createdAt: DateTime.fromMillisecondsSinceEpoch(nowMs, isUtc: true),
          updatedAt: DateTime.fromMillisecondsSinceEpoch(nowMs, isUtc: true),
        ),
      );

      return recoveryCode;
    } finally {
      masterMaterial.zeroize();
      identityKeys.zeroize();
      crypto.zeroize(identityPrivateBytes);
      crypto.zeroize(userKey);
      crypto.zeroize(recoveryKeyRaw);
      crypto.zeroize(recoveryEncKey);
      crypto.zeroize(defaultVaultKey);
    }
  }

  /// 解锁本地保险库
  Future<void> unlock(
    String masterPassword, {
    Uint8List? secretKey,
    String accountId = '',
    bool enforceMinKdfParams = true,
  }) async {
    final db = await database.open();
    final meta = await _readMetaMap(db);
    final kdfJson = meta[_metaKdfParams];
    final wrappedUserKeyStr = meta[_metaWrappedUserKey];
    if (kdfJson == null || wrappedUserKeyStr == null) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidFormat,
        '保险库尚未初始化',
      );
    }

    final kdfParams = KdfParams.fromJson(
      jsonDecode(kdfJson) as Map<String, dynamic>,
    );
    final masterMaterial = await crypto.deriveMasterKeyMaterial(
      masterPassword: masterPassword,
      params: kdfParams,
      secretKey: secretKey,
      accountId: accountId,
      enforceMinParams: enforceMinKdfParams,
    );

    try {
      final wrappedUserKey = EncryptedBox.fromEncodedString(wrappedUserKeyStr);
      final userKey = await crypto.unwrapKey(
        wrappedKey: wrappedUserKey,
        wrappingKey: masterMaterial.masterEncryptionKey,
        aad: _aad('user_key'),
      );

      lock();
      _userKey = userKey;
      _sessionMasterPassword = masterPassword;
      await _loadAllData(db);
    } on SafeCodeCryptoException catch (e) {
      if (e.code == CryptoErrorCode.authenticationFailed) {
        throw const SafeCodeCryptoException(
          CryptoErrorCode.invalidPassword,
          '主密码错误，无法解锁保险库',
        );
      }
      rethrow;
    } finally {
      masterMaterial.zeroize();
    }
  }

  /// 使用由生物识别（Keystore CryptoObject）解封的 UserKey 直接解锁
  Future<void> unlockWithUserKey(Uint8List unwrappedUserKey) async {
    if (unwrappedUserKey.length != 32) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidKeyLength,
        'UserKey 长度无效',
      );
    }
    final db = await database.open();
    lock();
    _userKey = Uint8List.fromList(unwrappedUserKey);
    await _loadAllData(db);
  }

  /// 导出当前内存中 UserKey 副本（仅供 Android Keystore 生物识别加密托管使用）
  Uint8List exportCurrentUserKeyCopy() {
    _assertUnlocked();
    return Uint8List.fromList(_userKey!);
  }

  /// 读取本机使用 UserKey 加密托管的云同步密钥（用于生物识别/PIN 解锁后的无感云同步）
  Future<Uint8List?> loadCachedCloudSyncKey() async {
    _assertUnlocked();
    final db = await database.open();
    final meta = await _readMetaMap(db);
    final raw = meta[_metaWrappedCloudSyncKey];
    if (raw == null || raw.isEmpty) return null;
    try {
      return await crypto.unwrapKey(
        wrappedKey: EncryptedBox.fromEncodedString(raw),
        wrappingKey: _userKey!,
        aad: _aad('cloud_sync_key'),
      );
    } on SafeCodeCryptoException {
      return null;
    }
  }

  /// 使用当前 UserKey 加密托管云同步密钥到本地数据库
  Future<void> saveCachedCloudSyncKey(Uint8List syncKey) async {
    _assertUnlocked();
    final db = await database.open();
    final wrapped = await crypto.wrapKey(
      targetKey: syncKey,
      wrappingKey: _userKey!,
      aad: _aad('cloud_sync_key'),
    );
    await db.insert(
      'local_meta',
      {
        'key': _metaWrappedCloudSyncKey,
        'value': wrapped.toEncodedString(),
      },
      conflictAlgorithm: ConflictAlgorithm.replace,
    );
  }

  /// 修改主密码（仅用新 MEK 重新封装 UserKey，无需重加密全部条目）
  Future<void> changeMasterPassword({
    required String currentPassword,
    required String newPassword,
    bool enforceMinKdfParams = true,
  }) async {
    _assertUnlocked();
    if (newPassword.length < 8) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidPassword,
        '新主密码长度不能少于 8 位',
      );
    }
    final db = await database.open();
    final meta = await _readMetaMap(db);
    final oldKdf = KdfParams.fromJson(
      jsonDecode(meta[_metaKdfParams]!) as Map<String, dynamic>,
    );
    final oldMaterial = await crypto.deriveMasterKeyMaterial(
      masterPassword: currentPassword,
      params: oldKdf,
      enforceMinParams: enforceMinKdfParams,
    );
    try {
      // 验证当前密码正确
      final checkKey = await crypto.unwrapKey(
        wrappedKey: EncryptedBox.fromEncodedString(meta[_metaWrappedUserKey]!),
        wrappingKey: oldMaterial.masterEncryptionKey,
        aad: _aad('user_key'),
      );
      crypto.zeroize(checkKey);
    } on SafeCodeCryptoException {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidPassword,
        '当前主密码不正确',
      );
    } finally {
      oldMaterial.zeroize();
    }

    final newKdf = KdfParams(
      memoryKiB: oldKdf.memoryKiB,
      iterations: oldKdf.iterations,
      parallelism: oldKdf.parallelism,
      salt: crypto.generateRandomBytes(32),
    );
    final newMaterial = await crypto.deriveMasterKeyMaterial(
      masterPassword: newPassword,
      params: newKdf,
      enforceMinParams: enforceMinKdfParams,
    );
    try {
      final newWrappedUserKey = await crypto.wrapKey(
        targetKey: _userKey!,
        wrappingKey: newMaterial.masterEncryptionKey,
        aad: _aad('user_key'),
      );
      final newAuthCheck = await crypto.sha256(newMaterial.authKey);

      await db.transaction((txn) async {
        await txn.insert(
          'local_meta',
          {'key': _metaKdfParams, 'value': jsonEncode(newKdf.toJson())},
          conflictAlgorithm: ConflictAlgorithm.replace,
        );
        await txn.insert(
          'local_meta',
          {
            'key': _metaWrappedUserKey,
            'value': newWrappedUserKey.toEncodedString(),
          },
          conflictAlgorithm: ConflictAlgorithm.replace,
        );
        await txn.insert(
          'local_meta',
          {'key': _metaAuthKeyCheck, 'value': base64Encode(newAuthCheck)},
          conflictAlgorithm: ConflictAlgorithm.replace,
        );
      });
      _sessionMasterPassword = newPassword;
    } finally {
      newMaterial.zeroize();
    }
  }

  /// 使用 256-bit 恢复码重置主密码并解锁（零知识账户恢复）
  Future<void> recoverWithRecoveryKey({
    required String recoveryCode,
    required String newMasterPassword,
    bool enforceMinKdfParams = true,
  }) async {
    if (newMasterPassword.length < 8) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidPassword,
        '新主密码长度不能少于 8 位',
      );
    }
    final db = await database.open();
    final meta = await _readMetaMap(db);
    final recoveryWrappedStr = meta[_metaRecoveryWrappedUserKey];
    final kdfJson = meta[_metaKdfParams];
    if (recoveryWrappedStr == null || kdfJson == null) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidFormat,
        '未找到恢复密钥数据',
      );
    }

    final rawRecoveryKey = crypto.parseRecoveryKey(recoveryCode);
    final recoveryEncKey =
        await crypto.deriveRecoveryEncryptionKey(rawRecoveryKey);
    Uint8List? recoveredUserKey;
    MasterKeyMaterial? newMaterial;
    try {
      recoveredUserKey = await crypto.unwrapKey(
        wrappedKey: EncryptedBox.fromEncodedString(recoveryWrappedStr),
        wrappingKey: recoveryEncKey,
        aad: _aad('recovery_user_key'),
      );

      final oldKdf = KdfParams.fromJson(jsonDecode(kdfJson) as Map<String, dynamic>);
      final newKdf = KdfParams(
        memoryKiB: oldKdf.memoryKiB,
        iterations: oldKdf.iterations,
        parallelism: oldKdf.parallelism,
        salt: crypto.generateRandomBytes(32),
      );
      newMaterial = await crypto.deriveMasterKeyMaterial(
        masterPassword: newMasterPassword,
        params: newKdf,
        enforceMinParams: enforceMinKdfParams,
      );
      final newWrappedUserKey = await crypto.wrapKey(
        targetKey: recoveredUserKey,
        wrappingKey: newMaterial.masterEncryptionKey,
        aad: _aad('user_key'),
      );
      final newAuthCheck = await crypto.sha256(newMaterial.authKey);

      await db.transaction((txn) async {
        await txn.insert(
          'local_meta',
          {'key': _metaKdfParams, 'value': jsonEncode(newKdf.toJson())},
          conflictAlgorithm: ConflictAlgorithm.replace,
        );
        await txn.insert(
          'local_meta',
          {
            'key': _metaWrappedUserKey,
            'value': newWrappedUserKey.toEncodedString(),
          },
          conflictAlgorithm: ConflictAlgorithm.replace,
        );
        await txn.insert(
          'local_meta',
          {'key': _metaAuthKeyCheck, 'value': base64Encode(newAuthCheck)},
          conflictAlgorithm: ConflictAlgorithm.replace,
        );
      });

      lock();
      _userKey = Uint8List.fromList(recoveredUserKey);
      await _loadAllData(db);
    } finally {
      crypto.zeroize(rawRecoveryKey);
      crypto.zeroize(recoveryEncKey);
      if (recoveredUserKey != null) crypto.zeroize(recoveredUserKey);
      newMaterial?.zeroize();
    }
  }

  /// 在已解锁状态下重新生成 256-bit 恢复密钥（旧恢复密钥立即永久作废）。
  ///
  /// - 若提供 [currentPassword]，会先通过 Argon2id 验证当前主密码。
  /// - 若用户在旧设备上已通过生物识别/PIN 解锁但忘记主密码，可传 `currentPassword: null`
  ///   直接基于内存中已解锁的 `UserKey` 签发新恢复密钥用于重置主密码。
  Future<String> regenerateRecoveryKey({
    String? currentPassword,
    bool enforceMinKdfParams = true,
  }) async {
    _assertUnlocked();
    final db = await database.open();
    if (currentPassword != null) {
      final meta = await _readMetaMap(db);
      final kdfJson = meta[_metaKdfParams];
      final wrappedStr = meta[_metaWrappedUserKey];
      if (kdfJson == null || wrappedStr == null) {
        throw const SafeCodeCryptoException(
          CryptoErrorCode.invalidFormat,
          '密码库元数据不完整',
        );
      }
      final kdf = KdfParams.fromJson(
        jsonDecode(kdfJson) as Map<String, dynamic>,
      );
      final material = await crypto.deriveMasterKeyMaterial(
        masterPassword: currentPassword,
        params: kdf,
        enforceMinParams: enforceMinKdfParams,
      );
      try {
        final checkKey = await crypto.unwrapKey(
          wrappedKey: EncryptedBox.fromEncodedString(wrappedStr),
          wrappingKey: material.masterEncryptionKey,
          aad: _aad('user_key'),
        );
        crypto.zeroize(checkKey);
      } on SafeCodeCryptoException {
        throw const SafeCodeCryptoException(
          CryptoErrorCode.invalidPassword,
          '当前主密码不正确',
        );
      } finally {
        material.zeroize();
      }
    }

    final recoveryKeyRaw = crypto.generateRandomBytes(32);
    final recoveryEncKey =
        await crypto.deriveRecoveryEncryptionKey(recoveryKeyRaw);
    try {
      final recoveryWrappedUserKey = await crypto.wrapKey(
        targetKey: _userKey!,
        wrappingKey: recoveryEncKey,
        aad: _aad('recovery_user_key'),
      );
      await db.insert(
        'local_meta',
        {
          'key': _metaRecoveryWrappedUserKey,
          'value': recoveryWrappedUserKey.toEncodedString(),
        },
        conflictAlgorithm: ConflictAlgorithm.replace,
      );
      return crypto.formatRecoveryKey(recoveryKeyRaw);
    } finally {
      crypto.zeroize(recoveryKeyRaw);
      crypto.zeroize(recoveryEncKey);
    }
  }

  /// 立即锁定并擦除内存中所有密钥与明文条目缓存
  void lock() {
    if (_userKey != null) {
      crypto.zeroize(_userKey!);
      _userKey = null;
    }
    _sessionMasterPassword = null;
    for (final key in _vaultKeys.values) {
      crypto.zeroize(key);
    }
    _vaultKeys.clear();
    _vaults.clear();
    _foldersById.clear();
    _itemsById.clear();
    _corruptedItemIds.clear();
  }

  // ==================== 多保险库管理 ====================

  Future<VaultSummary> createVault(String name) async {
    _assertUnlocked();
    final trimmed = name.trim();
    if (trimmed.isEmpty) {
      throw ArgumentError('保险库名称不能为空');
    }
    final vaultId = _uuid.v4();
    final vaultKey = crypto.generateRandomBytes(32);
    final nowMs = DateTime.now().toUtc().millisecondsSinceEpoch;

    final wrappedVaultKey = await crypto.wrapKey(
      targetKey: vaultKey,
      wrappingKey: _userKey!,
      aad: _aad('vault_key:$vaultId'),
    );
    final encName = await crypto.encrypt(
      plaintext: Uint8List.fromList(utf8.encode(trimmed)),
      key: vaultKey,
      aad: _aad('vault_name:$vaultId'),
    );

    final db = await database.open();
    await db.insert('vaults', {
      'id': vaultId,
      'encrypted_name': encName.toEncodedString(),
      'encrypted_vault_key': wrappedVaultKey.toEncodedString(),
      'key_version': 1,
      'is_default': 0,
      'created_at': nowMs,
      'updated_at': nowMs,
    });

    final summary = VaultSummary(
      id: vaultId,
      name: trimmed,
      isDefault: false,
      createdAt: DateTime.fromMillisecondsSinceEpoch(nowMs, isUtc: true),
      updatedAt: DateTime.fromMillisecondsSinceEpoch(nowMs, isUtc: true),
    );
    _vaultKeys[vaultId] = vaultKey;
    _vaults.add(summary);
    return summary;
  }

  Future<void> renameVault(String vaultId, String newName) async {
    _assertUnlocked();
    final vaultKey = _vaultKeys[vaultId];
    if (vaultKey == null) return;
    final trimmed = newName.trim();
    if (trimmed.isEmpty) return;

    final nowMs = DateTime.now().toUtc().millisecondsSinceEpoch;
    final encName = await crypto.encrypt(
      plaintext: Uint8List.fromList(utf8.encode(trimmed)),
      key: vaultKey,
      aad: _aad('vault_name:$vaultId'),
    );
    final db = await database.open();
    await db.update(
      'vaults',
      {'encrypted_name': encName.toEncodedString(), 'updated_at': nowMs},
      where: 'id = ?',
      whereArgs: [vaultId],
    );
    final idx = _vaults.indexWhere((v) => v.id == vaultId);
    if (idx >= 0) {
      final old = _vaults[idx];
      _vaults[idx] = VaultSummary(
        id: old.id,
        name: trimmed,
        isDefault: old.isDefault,
        createdAt: old.createdAt,
        updatedAt: DateTime.fromMillisecondsSinceEpoch(nowMs, isUtc: true),
      );
    }
  }

  Future<void> deleteVault(String vaultId) async {
    _assertUnlocked();
    if (_vaults.length <= 1) {
      throw StateError('至少需要保留一个保险库');
    }
    final target = _vaults.firstWhere(
      (v) => v.id == vaultId,
      orElse: () => throw StateError('保险库不存在'),
    );
    if (target.isDefault) {
      throw StateError('不能删除默认保险库');
    }
    final db = await database.open();
    await db.delete('vaults', where: 'id = ?', whereArgs: [vaultId]);
    final key = _vaultKeys.remove(vaultId);
    if (key != null) crypto.zeroize(key);
    _vaults.removeWhere((v) => v.id == vaultId);
    _foldersById.removeWhere((_, f) => f.vaultId == vaultId);
    _itemsById.removeWhere((_, item) => item.vaultId == vaultId);
  }

  // ==================== 文件夹与标签管理 ====================

  Future<VaultFolder> createFolder({
    required String vaultId,
    required String name,
    String? parentId,
  }) async {
    _assertUnlocked();
    final vaultKey = _vaultKeys[vaultId];
    if (vaultKey == null) throw StateError('保险库不存在');
    final folderId = _uuid.v4();
    final nowMs = DateTime.now().toUtc().millisecondsSinceEpoch;
    final encName = await crypto.encrypt(
      plaintext: Uint8List.fromList(utf8.encode(name.trim())),
      key: vaultKey,
      aad: _aad('folder_name:$vaultId:$folderId'),
    );
    final db = await database.open();
    await db.insert('folders', {
      'id': folderId,
      'vault_id': vaultId,
      'parent_id': parentId,
      'encrypted_name': encName.toEncodedString(),
      'created_at': nowMs,
    });
    final folder = VaultFolder(
      id: folderId,
      vaultId: vaultId,
      parentId: parentId,
      name: name.trim(),
      createdAt: DateTime.fromMillisecondsSinceEpoch(nowMs, isUtc: true),
    );
    _foldersById[folderId] = folder;
    return folder;
  }

  Future<void> renameFolder(String folderId, String newName) async {
    _assertUnlocked();
    final folder = _foldersById[folderId];
    if (folder == null) return;
    final vaultKey = _vaultKeys[folder.vaultId];
    if (vaultKey == null) return;
    final trimmed = newName.trim();
    if (trimmed.isEmpty) return;

    final encName = await crypto.encrypt(
      plaintext: Uint8List.fromList(utf8.encode(trimmed)),
      key: vaultKey,
      aad: _aad('folder_name:${folder.vaultId}:$folderId'),
    );
    final db = await database.open();
    await db.update(
      'folders',
      {'encrypted_name': encName.toEncodedString()},
      where: 'id = ?',
      whereArgs: [folderId],
    );
    _foldersById[folderId] = VaultFolder(
      id: folder.id,
      vaultId: folder.vaultId,
      parentId: folder.parentId,
      name: trimmed,
      createdAt: folder.createdAt,
    );
  }

  Future<void> deleteFolder(String folderId) async {
    _assertUnlocked();
    final db = await database.open();
    await db.delete('folders', where: 'id = ?', whereArgs: [folderId]);
    _foldersById.remove(folderId);
    // 将属于该文件夹的条目移出文件夹
    final affected =
        _itemsById.values.where((i) => i.folderId == folderId).toList();
    for (final item in affected) {
      await upsertItem(item.copyWith(clearFolderId: true));
    }
  }

  Map<String, int> listTagCounts({String? vaultId}) {
    _assertUnlocked();
    final counts = <String, int>{};
    for (final item in _itemsById.values) {
      if (item.isDeleted) continue;
      if (vaultId != null && item.vaultId != vaultId) continue;
      for (final tag in item.payload.tags) {
        counts[tag] = (counts[tag] ?? 0) + 1;
      }
    }
    return counts;
  }

  Future<void> renameTag(String oldTag, String newTag) async {
    _assertUnlocked();
    final trimmed = newTag.trim();
    if (trimmed.isEmpty || trimmed == oldTag) return;
    final affected = _itemsById.values
        .where((i) => i.payload.tags.contains(oldTag))
        .toList();
    for (final item in affected) {
      final newTags = item.payload.tags
          .map((t) => t == oldTag ? trimmed : t)
          .toSet()
          .toList();
      await upsertItem(item.copyWith(payload: item.payload.copyWith(tags: newTags)));
    }
  }

  Future<void> deleteTag(String tag) async {
    _assertUnlocked();
    final affected =
        _itemsById.values.where((i) => i.payload.tags.contains(tag)).toList();
    for (final item in affected) {
      final newTags = item.payload.tags.where((t) => t != tag).toList();
      await upsertItem(item.copyWith(payload: item.payload.copyWith(tags: newTags)));
    }
  }

  // ==================== 加密附件管理 ====================

  static String sanitizeFileName(String raw) {
    final base = raw.split(RegExp(r'[/\\]')).last;
    final cleaned = base
        .replaceAll(RegExp(r'[\x00-\x1F\x7F]'), '')
        .replaceAll('..', '_')
        .trim();
    return cleaned.isEmpty ? 'attachment.bin' : cleaned;
  }

  Future<AttachmentMeta> addAttachment({
    required String itemId,
    required String fileName,
    required Uint8List plaintextBytes,
    String mimeType = 'application/octet-stream',
  }) async {
    _assertUnlocked();
    if (plaintextBytes.length > maxAttachmentBytes) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidFormat,
        '单个附件不能超过 50 MiB',
      );
    }
    final item = _itemsById[itemId];
    if (item == null) throw StateError('条目不存在');
    final vaultKey = _vaultKeys[item.vaultId]!;

    final attachmentId = _uuid.v4();
    final safeName = sanitizeFileName(fileName);
    final now = DateTime.now().toUtc();
    final attKey = crypto.generateRandomBytes(32);

    try {
      final wrappedKey = await crypto.wrapKey(
        targetKey: attKey,
        wrappingKey: vaultKey,
        aad: _aad('att_key:${item.vaultId}:$itemId:$attachmentId'),
      );
      final encBlobBox = await crypto.encrypt(
        plaintext: plaintextBytes,
        key: attKey,
        aad: _aad('att_blob:${item.vaultId}:$itemId:$attachmentId'),
      );
      final encodedBlob = Uint8List.fromList(utf8.encode(encBlobBox.toEncodedString()));
      final shaHex = base64Encode(await crypto.sha256(encodedBlob));

      final meta = AttachmentMeta(
        id: attachmentId,
        fileName: safeName,
        mimeType: mimeType,
        byteSize: plaintextBytes.length,
        ciphertextSha256: shaHex,
        createdAt: now,
      );
      final encMeta = await crypto.encrypt(
        plaintext: Uint8List.fromList(utf8.encode(jsonEncode(meta.toJson()))),
        key: attKey,
        aad: _aad('att_meta:${item.vaultId}:$itemId:$attachmentId'),
      );

      final db = await database.open();
      await db.insert('attachments', {
        'id': attachmentId,
        'vault_id': item.vaultId,
        'item_id': itemId,
        'encrypted_key': wrappedKey.toEncodedString(),
        'encrypted_meta': encMeta.toEncodedString(),
        'encrypted_blob': encodedBlob,
        'ciphertext_sha256': shaHex,
        'byte_size': plaintextBytes.length,
        'created_at': now.millisecondsSinceEpoch,
      });

      final updatedAttachments = [...item.payload.attachments, meta];
      await upsertItem(
        item.copyWith(
          payload: item.payload.copyWith(attachments: updatedAttachments),
        ),
      );
      return meta;
    } finally {
      crypto.zeroize(attKey);
    }
  }

  Future<Uint8List> readAttachmentBytes(String attachmentId) async {
    _assertUnlocked();
    final db = await database.open();
    final rows = await db.query(
      'attachments',
      where: 'id = ?',
      whereArgs: [attachmentId],
      limit: 1,
    );
    if (rows.isEmpty) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidFormat,
        '附件不存在',
      );
    }
    final row = rows.first;
    final vaultId = row['vault_id'] as String;
    final itemId = row['item_id'] as String;
    final vaultKey = _vaultKeys[vaultId];
    if (vaultKey == null) throw StateError('所属保险库未解锁');

    final attKey = await crypto.unwrapKey(
      wrappedKey: EncryptedBox.fromEncodedString(row['encrypted_key'] as String),
      wrappingKey: vaultKey,
      aad: _aad('att_key:$vaultId:$itemId:$attachmentId'),
    );
    try {
      final rawBlob = row['encrypted_blob'] as Uint8List;
      final box = EncryptedBox.fromEncodedString(utf8.decode(rawBlob));
      return await crypto.decrypt(
        box: box,
        key: attKey,
        aad: _aad('att_blob:$vaultId:$itemId:$attachmentId'),
      );
    } finally {
      crypto.zeroize(attKey);
    }
  }

  Future<void> deleteAttachment(String itemId, String attachmentId) async {
    _assertUnlocked();
    final db = await database.open();
    await db.delete('attachments', where: 'id = ?', whereArgs: [attachmentId]);
    final item = _itemsById[itemId];
    if (item != null) {
      final remaining =
          item.payload.attachments.where((a) => a.id != attachmentId).toList();
      await upsertItem(
        item.copyWith(payload: item.payload.copyWith(attachments: remaining)),
      );
    }
  }

  // ==================== 条目 CRUD 与原子批量导入 ====================

  Future<VaultItem> createItem({
    required VaultItemType type,
    required VaultItemPayload payload,
    String? vaultId,
    bool isFavorite = false,
    String? folderId,
  }) async {
    _assertUnlocked();
    final targetVaultId = vaultId ?? defaultVault!.id;
    final now = DateTime.now().toUtc();
    final item = VaultItem(
      id: _uuid.v4(),
      vaultId: targetVaultId,
      type: type,
      payload: payload,
      isFavorite: isFavorite,
      folderId: folderId,
      revision: 1,
      createdAt: now,
      updatedAt: now,
    );
    return upsertItem(item);
  }

  Future<VaultItem> upsertItem(VaultItem item) async {
    _assertUnlocked();
    final vaultKey = _vaultKeys[item.vaultId];
    if (vaultKey == null) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidFormat,
        '目标保险库不存在或未解锁',
      );
    }

    final effectiveItem = _prepareEffectiveItem(item);
    final rowMap = await _encryptItemRow(effectiveItem, vaultKey);

    final db = await database.open();
    await db.transaction((txn) async {
      await txn.insert(
        'items',
        rowMap,
        conflictAlgorithm: ConflictAlgorithm.replace,
      );
      await txn.insert('sync_outbox', {
        'entity_type': 'item',
        'entity_id': effectiveItem.id,
        'operation': 'UPSERT',
        'base_revision': effectiveItem.revision,
        'queued_at': DateTime.now().toUtc().millisecondsSinceEpoch,
      });
    });

    _itemsById[effectiveItem.id] = effectiveItem;
    return effectiveItem;
  }

  /// 事务级原子批量导入（支持中途取消并完整回滚，绝不破坏现有保险库数据）
  Future<int> importBatchAtomically({
    required String vaultId,
    required List<({VaultItem item, List<({String fileName, String mimeType, Uint8List bytes})> rawAttachments})> entries,
    bool Function()? isCancelled,
    void Function(int done, int total)? onProgress,
  }) async {
    _assertUnlocked();
    final vaultKey = _vaultKeys[vaultId];
    if (vaultKey == null) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidFormat,
        '目标保险库不存在或未解锁',
      );
    }

    final db = await database.open();
    final stagedItems = <String, VaultItem>{};

    await db.transaction((txn) async {
      for (var i = 0; i < entries.length; i++) {
        if (isCancelled != null && isCancelled()) {
          throw const ImportCancelledException();
        }
        final entry = entries[i];
        var item = entry.item.copyWith(vaultId: vaultId);

        // 预先为附件生成元数据并加密写入 attachments 表
        final attMetas = <AttachmentMeta>[...item.payload.attachments];
        final pendingAttRows = <Map<String, Object?>>[];

        for (final rawAtt in entry.rawAttachments) {
          if (rawAtt.bytes.length > maxAttachmentBytes) {
            throw const SafeCodeCryptoException(
              CryptoErrorCode.invalidFormat,
              '导入附件超过 50 MiB 安全限制',
            );
          }
          final attId = _uuid.v4();
          final safeName = sanitizeFileName(rawAtt.fileName);
          final now = DateTime.now().toUtc();
          final attKey = crypto.generateRandomBytes(32);
          try {
            final wrappedKey = await crypto.wrapKey(
              targetKey: attKey,
              wrappingKey: vaultKey,
              aad: _aad('att_key:$vaultId:${item.id}:$attId'),
            );
            final encBlobBox = await crypto.encrypt(
              plaintext: rawAtt.bytes,
              key: attKey,
              aad: _aad('att_blob:$vaultId:${item.id}:$attId'),
            );
            final encodedBlob =
                Uint8List.fromList(utf8.encode(encBlobBox.toEncodedString()));
            final shaHex = base64Encode(await crypto.sha256(encodedBlob));
            final meta = AttachmentMeta(
              id: attId,
              fileName: safeName,
              mimeType: rawAtt.mimeType,
              byteSize: rawAtt.bytes.length,
              ciphertextSha256: shaHex,
              createdAt: now,
            );
            final encMeta = await crypto.encrypt(
              plaintext:
                  Uint8List.fromList(utf8.encode(jsonEncode(meta.toJson()))),
              key: attKey,
              aad: _aad('att_meta:$vaultId:${item.id}:$attId'),
            );
            attMetas.add(meta);
            pendingAttRows.add({
              'id': attId,
              'vault_id': vaultId,
              'item_id': item.id,
              'encrypted_key': wrappedKey.toEncodedString(),
              'encrypted_meta': encMeta.toEncodedString(),
              'encrypted_blob': encodedBlob,
              'ciphertext_sha256': shaHex,
              'byte_size': rawAtt.bytes.length,
              'created_at': now.millisecondsSinceEpoch,
            });
          } finally {
            crypto.zeroize(attKey);
          }
        }

        item = item.copyWith(
          payload: item.payload.copyWith(attachments: attMetas),
        );
        final effective = _prepareEffectiveItem(item);
        final itemRow = await _encryptItemRow(effective, vaultKey);

        await txn.insert(
          'items',
          itemRow,
          conflictAlgorithm: ConflictAlgorithm.replace,
        );
        for (final attRow in pendingAttRows) {
          await txn.insert(
            'attachments',
            attRow,
            conflictAlgorithm: ConflictAlgorithm.replace,
          );
        }
        await txn.insert('sync_outbox', {
          'entity_type': 'item',
          'entity_id': effective.id,
          'operation': 'UPSERT',
          'base_revision': effective.revision,
          'queued_at': DateTime.now().toUtc().millisecondsSinceEpoch,
        });

        stagedItems[effective.id] = effective;
        onProgress?.call(i + 1, entries.length);
      }
    });

    // 事务提交成功后才更新内存缓存
    _itemsById.addAll(stagedItems);
    return stagedItems.length;
  }

  Future<void> toggleFavorite(String itemId) async {
    _assertUnlocked();
    final item = _itemsById[itemId];
    if (item == null) return;
    await upsertItem(item.copyWith(isFavorite: !item.isFavorite));
  }

  Future<void> softDeleteItem(String itemId) async {
    _assertUnlocked();
    final item = _itemsById[itemId];
    if (item == null) return;
    await upsertItem(item.copyWith(deletedAt: DateTime.now().toUtc()));
  }

  Future<void> restoreItem(String itemId) async {
    _assertUnlocked();
    final item = _itemsById[itemId];
    if (item == null) return;
    await upsertItem(item.copyWith(clearDeletedAt: true));
  }

  Future<void> permanentlyDeleteItem(String itemId) async {
    _assertUnlocked();
    final db = await database.open();
    await db.delete('items', where: 'id = ?', whereArgs: [itemId]);
    _itemsById.remove(itemId);
  }

  Future<void> emptyTrash({String? vaultId}) async {
    _assertUnlocked();
    final toDelete = _itemsById.values
        .where((i) => i.isDeleted && (vaultId == null || i.vaultId == vaultId))
        .map((i) => i.id)
        .toList();
    final db = await database.open();
    await db.transaction((txn) async {
      for (final id in toDelete) {
        await txn.delete('items', where: 'id = ?', whereArgs: [id]);
      }
    });
    for (final id in toDelete) {
      _itemsById.remove(id);
    }
  }

  List<VaultItem> listAllItems({String? vaultId}) {
    _assertUnlocked();
    final results = _itemsById.values
        .where((item) => vaultId == null || item.vaultId == vaultId)
        .toList();
    results.sort((a, b) => b.updatedAt.compareTo(a.updatedAt));
    return results;
  }

  List<VaultItem> listItems({
    String query = '',
    VaultItemType? type,
    bool onlyFavorites = false,
    bool onlyDeleted = false,
    String? vaultId,
    String? folderId,
    String? tag,
  }) {
    return filterItems(
      listAllItems(vaultId: vaultId),
      query: query,
      type: type,
      onlyFavorites: onlyFavorites,
      onlyDeleted: onlyDeleted,
      folderId: folderId,
      tag: tag,
    );
  }

  static List<VaultItem> filterItems(
    List<VaultItem> source, {
    String query = '',
    VaultItemType? type,
    bool onlyFavorites = false,
    bool onlyDeleted = false,
    String? vaultId,
    String? folderId,
    String? tag,
  }) {
    final normalizedQuery = query.trim().toLowerCase();
    final results = source.where((item) {
      if (vaultId != null && item.vaultId != vaultId) return false;
      if (onlyDeleted) {
        if (!item.isDeleted) return false;
      } else {
        if (item.isDeleted) return false;
      }
      if (onlyFavorites && !item.isFavorite) return false;
      if (type != null && item.type != type) return false;
      if (folderId != null && item.folderId != folderId) return false;
      if (tag != null && !item.payload.tags.contains(tag)) return false;
      if (normalizedQuery.isEmpty) return true;

      final p = item.payload;
      return p.title.toLowerCase().contains(normalizedQuery) ||
          p.username.toLowerCase().contains(normalizedQuery) ||
          p.email.toLowerCase().contains(normalizedQuery) ||
          p.notes.toLowerCase().contains(normalizedQuery) ||
          p.urls.any((u) => u.toLowerCase().contains(normalizedQuery)) ||
          p.tags.any((t) => t.toLowerCase().contains(normalizedQuery));
    }).toList();

    results.sort((a, b) => b.updatedAt.compareTo(a.updatedAt));
    return results;
  }

  VaultItem? getItemById(String id) => _itemsById[id];

  // ==================== 内部工具方法 ====================

  VaultItem _prepareEffectiveItem(VaultItem item) {
    final existing = _itemsById[item.id];
    if (existing == null) {
      // 新建含密码条目时即刻记录初始密码历史，确保每个密码都有完整历史轨迹
      if (item.payload.password.isNotEmpty &&
          item.payload.passwordHistory.isEmpty) {
        return item.copyWith(
          payload: item.payload.copyWith(
            passwordHistory: [
              PasswordHistoryEntry(
                password: item.payload.password,
                changedAt: item.updatedAt,
              ),
            ],
          ),
        );
      }
      return item;
    }
    var updatedPayload = item.payload;
    if (item.payload.password.isNotEmpty &&
        existing.payload.password != item.payload.password) {
      final history = [
        PasswordHistoryEntry(
          password: item.payload.password,
          changedAt: DateTime.now().toUtc(),
        ),
        if (existing.payload.password.isNotEmpty &&
            !item.payload.passwordHistory
                .any((h) => h.password == existing.payload.password))
          PasswordHistoryEntry(
            password: existing.payload.password,
            changedAt: existing.updatedAt,
          ),
        ...item.payload.passwordHistory,
      ].take(30).toList();
      updatedPayload = updatedPayload.copyWith(passwordHistory: history);
    }
    return item.copyWith(
      payload: updatedPayload,
      revision: existing.revision + 1,
      updatedAt: DateTime.now().toUtc(),
    );
  }

  Future<Map<String, Object?>> _encryptItemRow(
    VaultItem effectiveItem,
    Uint8List vaultKey,
  ) async {
    final envelopeJson = {
      'type': effectiveItem.type.code,
      'isFavorite': effectiveItem.isFavorite,
      'folderId': effectiveItem.folderId,
      'deletedAt': effectiveItem.deletedAt?.millisecondsSinceEpoch,
      'payload': effectiveItem.payload.toJson(),
    };

    final itemDek = crypto.generateRandomBytes(32);
    final payloadBytes =
        Uint8List.fromList(utf8.encode(jsonEncode(envelopeJson)));

    try {
      final wrappedDek = await crypto.wrapKey(
        targetKey: itemDek,
        wrappingKey: vaultKey,
        aad: _aad('item_key:${effectiveItem.vaultId}:${effectiveItem.id}'),
      );
      final encryptedPayload = await crypto.encrypt(
        plaintext: payloadBytes,
        key: itemDek,
        aad: _aad('item_payload:${effectiveItem.vaultId}:${effectiveItem.id}'),
      );
      return {
        'id': effectiveItem.id,
        'vault_id': effectiveItem.vaultId,
        'encrypted_item_key': wrappedDek.toEncodedString(),
        'encrypted_payload': encryptedPayload.toEncodedString(),
        'aad_version': 2,
        'revision': effectiveItem.revision,
        'created_at': effectiveItem.createdAt.millisecondsSinceEpoch,
        'updated_at': effectiveItem.updatedAt.millisecondsSinceEpoch,
      };
    } finally {
      crypto.zeroize(itemDek);
      crypto.zeroize(payloadBytes);
    }
  }

  Future<Map<String, String>> _readMetaMap(Database db) async {
    final rows = await db.query('local_meta');
    return {
      for (final row in rows) row['key'] as String: row['value'] as String,
    };
  }

  Future<void> _loadAllData(Database db) async {
    final vaultRows = await db.query('vaults');
    for (final row in vaultRows) {
      final vaultId = row['id'] as String;
      final wrappedVaultKey = EncryptedBox.fromEncodedString(
        row['encrypted_vault_key'] as String,
      );
      final vaultKey = await crypto.unwrapKey(
        wrappedKey: wrappedVaultKey,
        wrappingKey: _userKey!,
        aad: _aad('vault_key:$vaultId'),
      );
      final encName =
          EncryptedBox.fromEncodedString(row['encrypted_name'] as String);
      final nameBytes = await crypto.decrypt(
        box: encName,
        key: vaultKey,
        aad: _aad('vault_name:$vaultId'),
      );

      _vaultKeys[vaultId] = vaultKey;
      _vaults.add(
        VaultSummary(
          id: vaultId,
          name: utf8.decode(nameBytes),
          isDefault: (row['is_default'] as int) == 1,
          createdAt: DateTime.fromMillisecondsSinceEpoch(
            row['created_at'] as int,
            isUtc: true,
          ),
          updatedAt: DateTime.fromMillisecondsSinceEpoch(
            row['updated_at'] as int,
            isUtc: true,
          ),
        ),
      );
    }

    final folderRows = await db.query('folders');
    for (final row in folderRows) {
      final folderId = row['id'] as String;
      final vaultId = row['vault_id'] as String;
      final vaultKey = _vaultKeys[vaultId];
      if (vaultKey == null) continue;
      try {
        final nameBytes = await crypto.decrypt(
          box: EncryptedBox.fromEncodedString(row['encrypted_name'] as String),
          key: vaultKey,
          aad: _aad('folder_name:$vaultId:$folderId'),
        );
        _foldersById[folderId] = VaultFolder(
          id: folderId,
          vaultId: vaultId,
          parentId: row['parent_id'] as String?,
          name: utf8.decode(nameBytes),
          createdAt: DateTime.fromMillisecondsSinceEpoch(
            row['created_at'] as int,
            isUtc: true,
          ),
        );
      } catch (_) {
        // 损坏的文件夹安全跳过
      }
    }

    final itemRows = await db.query('items');
    for (final row in itemRows) {
      final itemId = row['id'] as String;
      final vaultId = row['vault_id'] as String;
      final vaultKey = _vaultKeys[vaultId];
      if (vaultKey == null) continue;

      Uint8List? itemDek;
      Uint8List? payloadBytes;
      try {
        final wrappedDek = EncryptedBox.fromEncodedString(
          row['encrypted_item_key'] as String,
        );
        itemDek = await crypto.unwrapKey(
          wrappedKey: wrappedDek,
          wrappingKey: vaultKey,
          aad: _aad('item_key:$vaultId:$itemId'),
        );
        final encPayload = EncryptedBox.fromEncodedString(
          row['encrypted_payload'] as String,
        );
        payloadBytes = await crypto.decrypt(
          box: encPayload,
          key: itemDek,
          aad: _aad('item_payload:$vaultId:$itemId'),
        );
        final envelope =
            jsonDecode(utf8.decode(payloadBytes)) as Map<String, dynamic>;
        final type = VaultItemType.fromCode(envelope['type'] as int? ?? 0);
        final isFavorite = envelope['isFavorite'] as bool? ?? false;
        final folderId = envelope['folderId'] as String?;
        final deletedAtMs = envelope['deletedAt'] as int?;
        final payloadJson =
            envelope['payload'] as Map<String, dynamic>? ?? const {};

        _itemsById[itemId] = VaultItem(
          id: itemId,
          vaultId: vaultId,
          type: type,
          payload: VaultItemPayload.fromJson(payloadJson),
          isFavorite: isFavorite,
          folderId: folderId,
          revision: row['revision'] as int,
          createdAt: DateTime.fromMillisecondsSinceEpoch(
            row['created_at'] as int,
            isUtc: true,
          ),
          updatedAt: DateTime.fromMillisecondsSinceEpoch(
            row['updated_at'] as int,
            isUtc: true,
          ),
          deletedAt: deletedAtMs == null
              ? null
              : DateTime.fromMillisecondsSinceEpoch(deletedAtMs, isUtc: true),
        );
      } catch (_) {
        _corruptedItemIds.add(itemId);
      } finally {
        if (itemDek != null) crypto.zeroize(itemDek);
        if (payloadBytes != null) crypto.zeroize(payloadBytes);
      }
    }
  }

  Uint8List _aad(String domain) =>
      Uint8List.fromList(utf8.encode('safecode:v2:$domain'));

  void _assertUnlocked() {
    if (!isUnlocked) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidPassword,
        '保险库处于锁定状态，请先解锁',
      );
    }
  }
}
