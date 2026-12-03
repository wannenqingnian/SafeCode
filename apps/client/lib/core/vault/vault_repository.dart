import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:sqflite/sqflite.dart';
import 'package:uuid/uuid.dart';

import '../crypto/crypto_engine.dart';
import '../crypto/crypto_models.dart';
import '../crypto/rust_argon2_ffi.dart';
import 'vault_database.dart';
import 'vault_models.dart';

class ImportCancelledException implements Exception {
  const ImportCancelledException();
  @override
  String toString() => '导入已取消，所有变更已回滚';
}

typedef VaultImportEntry = ({
  VaultItem item,
  List<({String fileName, String mimeType, Uint8List bytes})> rawAttachments,
});

/// 零知识本地加密保险库仓库（v3：多保险库、文件夹、标签、加密附件、密码轮换、恢复码恢复、原子批量导入）
class VaultRepository {
  VaultRepository({required this.database, required this.crypto});

  final VaultDatabase database;
  final CryptoEngine crypto;
  final Uuid _uuid = const Uuid();

  static const int maxAttachmentBytes = 50 * 1024 * 1024; // 50 MiB

  static const _metaKdfParams = 'kdf_params';
  static const _metaWrappedUserKey = 'wrapped_user_key';
  static const _metaRecoveryWrappedUserKey = 'recovery_wrapped_user_key';
  static const _metaAuthKeyCheck = 'auth_key_sha256';
  static const _metaIdentityPublicKeys = 'identity_public_keys';
  static const _metaWrappedIdentityPrivateKeys =
      'wrapped_identity_private_keys';
  static const _metaPreferredUnlockMethod = 'preferred_unlock_method';
  static const _metaRecentTemplates = 'recent_templates';
  static const _metaFailedUnlockCount = 'failed_unlock_count';
  static const _metaRecentlyViewedIds = 'recently_viewed_ids';
  static const maxEncryptedBackupBytes = 256 * 1024 * 1024;

  static const _metaWrappedCloudSyncKey = 'wrapped_cloud_sync_key';
  static const _metaCloudRotationPending = 'cloud_password_rotation_pending';
  static const _metaPasswordReminder = 'password_reminder_at';
  static const _metaWrappedAutoBackupKey = 'wrapped_auto_backup_key';

  Future<EncryptedBox?>? _editorDraft;
  static final _editorDraftAad = Uint8List.fromList(
    utf8.encode('editor-draft:v1'),
  );

  void preserveEditorDraft(Map<String, dynamic> draft) {
    final key = _userKey;
    if (key == null) return;
    final plaintext = Uint8List.fromList(utf8.encode(jsonEncode(draft)));
    _editorDraft = _sealEditorDraft(plaintext, Uint8List.fromList(key));
  }

  Future<EncryptedBox?> _sealEditorDraft(
    Uint8List plaintext,
    Uint8List key,
  ) async {
    try {
      return await crypto.encrypt(
        plaintext: plaintext,
        key: key,
        aad: _editorDraftAad,
      );
    } catch (_) {
      return null;
    } finally {
      crypto.zeroize(plaintext);
      crypto.zeroize(key);
    }
  }

  Future<Map<String, dynamic>?> takeEditorDraft() async {
    final draft = _editorDraft;
    final key = _userKey;
    if (draft == null || key == null) return null;
    final box = await draft;
    if (!identical(key, _userKey) || !identical(draft, _editorDraft)) {
      return null;
    }
    if (box == null) {
      _editorDraft = null;
      return null;
    }
    final keyCopy = Uint8List.fromList(key);
    Uint8List? plaintext;
    try {
      plaintext = await crypto.decrypt(
        box: box,
        key: keyCopy,
        aad: _editorDraftAad,
      );
      if (!identical(key, _userKey) || !identical(draft, _editorDraft)) {
        return null;
      }
      _editorDraft = null;
      return jsonDecode(utf8.decode(plaintext)) as Map<String, dynamic>;
    } on SafeCodeCryptoException {
      if (identical(draft, _editorDraft)) _editorDraft = null;
      return null;
    } finally {
      crypto.zeroize(keyCopy);
      if (plaintext != null) crypto.zeroize(plaintext);
    }
  }

  Uint8List? _userKey;
  String? _sessionMasterPassword;
  final Map<String, Uint8List> _vaultKeys = {};
  final List<VaultSummary> _vaults = [];
  final Map<String, VaultFolder> _foldersById = {};
  final Map<String, VaultItem> _itemsById = {};
  final List<String> _corruptedItemIds = [];

  bool get isUnlocked => _userKey != null;

  bool Function() captureUnlockedSession() {
    final key = _userKey;
    return () => key != null && identical(key, _userKey);
  }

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
    return await _readMetaValue(_metaWrappedUserKey) != null;
  }

  Future<String?> _readMetaValue(String key) async =>
      (await database.readMetadata(await database.open(), key: key))[key];

  Future<void> _writeMetaValue(String key, String? value) async =>
      database.writeMetadata(await database.open(), key, value);

  Future<String?> quickUnlockIdentity() async =>
      _quickUnlockIdentityFrom(await _readMetaValue(_metaWrappedUserKey));

  Future<String?> _quickUnlockIdentityFrom(String? wrapped) async {
    if (wrapped == null) return null;
    return base64Encode(
      await crypto.sha256(Uint8List.fromList(utf8.encode(wrapped))),
    );
  }

  Future<({
    bool initialized,
    String? quickUnlockIdentity,
    String preferredMethod,
    List<String> recentlyViewedIds,
  })> readStartupMetadata() async {
    final meta = await _readMetaMap(await database.open());
    final wrapped = meta[_metaWrappedUserKey];
    return (
      initialized: wrapped != null,
      quickUnlockIdentity: await _quickUnlockIdentityFrom(wrapped),
      preferredMethod: _preferredUnlockMethod(meta[_metaPreferredUnlockMethod]),
      recentlyViewedIds: _decodeRecentlyViewedIds(meta[_metaRecentlyViewedIds]),
    );
  }

  Future<bool> updatePasswordReminder({int? dueAfterDays}) async {
    final db = await database.open();
    bool isDue(DateTime now, String? value) {
      if (dueAfterDays == null || value == null) return true;
      final previous = DateTime.tryParse(value);
      return previous == null ||
          now.isBefore(previous) ||
          now.difference(previous) >= Duration(days: dueAfterDays);
    }

    if (database.useRustItems) {
      if (dueAfterDays == null) {
        await database.writeMetadata(
          db,
          _metaPasswordReminder,
          DateTime.now().toUtc().toIso8601String(),
        );
        return true;
      }
      while (true) {
        final meta = await database.readMetadata(
          db,
          key: _metaPasswordReminder,
        );
        final previous = meta[_metaPasswordReminder];
        final now = DateTime.now().toUtc();
        if (!isDue(now, previous)) return false;
        if (await database.compareAndWriteRustMetadata(
          db,
          _metaPasswordReminder,
          previous,
          now.toIso8601String(),
        )) {
          return true;
        }
      }
    }
    return db.transaction((txn) async {
      final now = DateTime.now().toUtc();
      if (dueAfterDays != null) {
        final meta = await database.readMetadata(
          txn,
          key: _metaPasswordReminder,
        );
        if (!isDue(now, meta[_metaPasswordReminder])) return false;
      }
      await txn.insert('local_meta', {
        'key': _metaPasswordReminder,
        'value': now.toIso8601String(),
      }, conflictAlgorithm: ConflictAlgorithm.replace);
      return true;
    });
  }

  /// 读取上次记住的解锁方式（'password' 或 'biometric'）
  Future<String> getPreferredUnlockMethod() async =>
      _preferredUnlockMethod(await _readMetaValue(_metaPreferredUnlockMethod));

  static String _preferredUnlockMethod(String? method) =>
      method == 'prefix' || method == 'biometric' ? method! : 'password';

  /// 持久化记住用户上次使用的解锁方式
  Future<void> setPreferredUnlockMethod(String method) async {
    await _writeMetaValue(_metaPreferredUnlockMethod, method);
  }

  /// 读取最近使用的模板 ID 列表（用于选择模板弹窗顶部 MRU 置顶）
  Future<List<String>> getRecentTemplateIds() async {
    final value = await _readMetaValue(_metaRecentTemplates);
    if (value == null) return const [];
    try {
      final list = jsonDecode(value) as List<dynamic>;
      return list.map((e) => e.toString()).toList();
    } catch (_) {
      return const [];
    }
  }

  Future<void> recordRecentTemplate(String templateId) async {
    final current = await getRecentTemplateIds();
    final updated = [
      templateId,
      ...current.where((id) => id != templateId),
    ].take(5).toList();
    await _writeMetaValue(_metaRecentTemplates, jsonEncode(updated));
  }

  /// 持久化错误解锁次数（用于数据自毁防暴力破解）
  Future<int> getFailedUnlockCount() async {
    return int.tryParse(await _readMetaValue(_metaFailedUnlockCount) ?? '') ??
        0;
  }

  Future<int> incrementFailedUnlockCount() async {
    return database.incrementUnlockFailures(await database.open());
  }

  Future<void> resetFailedUnlockCount() async {
    await _writeMetaValue(_metaFailedUnlockCount, null);
  }

  /// 彻底抹除本机所有保险库数据、附件与密钥（不影响云端同步数据）
  Future<void> eraseAllLocalData() async {
    _editorDraft = null;
    lock();
    await database.eraseContents(await database.open());
  }

  /// 记录最近查看的条目 ID（用于侧边栏“历史记录”视图）
  Future<List<String>> getRecentlyViewedIds() async =>
      _decodeRecentlyViewedIds(await _readMetaValue(_metaRecentlyViewedIds));

  static List<String> _decodeRecentlyViewedIds(String? value) {
    if (value == null) return const [];
    try {
      final list = jsonDecode(value) as List<dynamic>;
      return list.map((e) => e.toString()).toList();
    } catch (_) {
      return const [];
    }
  }

  Future<List<String>> recordItemViewed(String itemId) async {
    final current = await getRecentlyViewedIds();
    final updated = [
      itemId,
      ...current.where((id) => id != itemId),
    ].take(50).toList();
    await _writeMetaValue(_metaRecentlyViewedIds, jsonEncode(updated));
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

  /// 执行一次本地自动加密备份，保留最近 5 份。
  Future<String> createAutoEncryptedBackup({
    Directory? targetDirOverride,
  }) async {
    _assertUnlocked();
    final backupDir = await _autoBackupDirectory(targetDirOverride);
    if (!await backupDir.exists()) {
      await backupDir.create(recursive: true);
    }

    final meta = await _readMetaMap(await database.open());
    final wrappedBackupKey = meta[_metaWrappedAutoBackupKey];
    if (wrappedBackupKey == null) {
      throw StateError('请用主密码解锁一次，再创建自动备份');
    }
    final backupKey = await crypto.unwrapKey(
      wrappedKey: EncryptedBox.fromEncodedString(wrappedBackupKey),
      wrappingKey: _userKey!,
      aad: _aad('auto_backup_key:v2'),
    );
    Uint8List? plain;
    try {
      plain = Uint8List.fromList(
        utf8.encode(jsonEncode(await exportBackupSnapshot())),
      );
      final ts = DateTime.now().toLocal().toIso8601String().replaceAll(
        RegExp(r'[:.]'),
        '-',
      );
      final file = File(p.join(backupDir.path, 'auto_backup_$ts.scbak'));
      final temp = File('${file.path}.${_uuid.v4()}.tmp');
      try {
        final native = crypto is DartCryptoEngine
            ? (crypto as DartCryptoEngine).nativeCore
            : null;
        final List<int> encoded;
        if (native != null) {
          encoded = native.sealAutoBackupV2(
            snapshot: plain,
            backupKey: backupKey,
            kdf: jsonDecode(meta[_metaKdfParams]!) as Map<String, dynamic>,
          );
        } else {
          final box = await crypto.encrypt(
            plaintext: plain,
            key: backupKey,
            aad: _aad('auto_backup:v2'),
          );
          encoded = utf8.encode(
            jsonEncode({
              'magic': 'SAFECODE_AUTOBACKUP_V2',
              'kdf': jsonDecode(meta[_metaKdfParams]!),
              'box': box.toJson(),
            }),
          );
        }
        if (encoded.length > maxEncryptedBackupBytes) {
          throw const FormatException('备份文件超过 256 MB');
        }
        await temp.writeAsBytes(encoded, flush: true);
        await temp.rename(file.path);
      } finally {
        if (await temp.exists()) await temp.delete();
      }

      // 轮转仅保留最新 5 份
      final existing = await _autoBackupFiles(backupDir);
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
      if (plain != null) crypto.zeroize(plain);
    }
  }

  Future<File?> latestAutoBackup() async {
    _assertUnlocked();
    final files = await _autoBackupFiles(await _autoBackupDirectory());
    return files.isEmpty ? null : files.first;
  }

  Future<Directory> _autoBackupDirectory([Directory? override]) async {
    final base =
        override ??
        (Platform.isAndroid ? await getExternalStorageDirectory() : null) ??
        await getApplicationDocumentsDirectory();
    return Directory(p.join(base.path, 'SafeCodeAutoBackups'));
  }

  Future<List<File>> _autoBackupFiles(Directory directory) async {
    if (!await directory.exists()) return [];
    final files = await directory
        .list(followLinks: false)
        .where((f) => f is File && f.path.endsWith('.scbak'))
        .cast<File>()
        .toList();
    return files..sort((a, b) => b.path.compareTo(a.path));
  }

  Future<Map<String, dynamic>> decryptAutoBackup(
    Map<String, dynamic> envelope,
    String password, {
    bool enforceMinKdfParams = true,
  }) async {
    _assertUnlocked();
    final legacy = envelope['magic'] == 'SAFECODE_AUTOBACKUP_V1';
    final native = crypto is DartCryptoEngine
        ? (crypto as DartCryptoEngine).nativeCore
        : null;
    Uint8List? backupKey;
    Uint8List? plain;
    try {
      if (!legacy && native != null) {
        plain = native.openAutoBackupV2(
          envelope: Uint8List.fromList(utf8.encode(jsonEncode(envelope))),
          password: password,
          enforceMinimum: enforceMinKdfParams,
        );
        return jsonDecode(utf8.decode(plain)) as Map<String, dynamic>;
      }
      if (legacy) {
        backupKey = await crypto.deriveAutoBackupKey(_userKey!, legacy: true);
      } else {
        final material = await crypto.deriveMasterKeyMaterial(
          masterPassword: password,
          params: KdfParams.fromJson(envelope['kdf'] as Map<String, dynamic>),
          enforceMinParams: enforceMinKdfParams,
        );
        try {
          backupKey = await crypto.deriveAutoBackupKey(
            material.masterEncryptionKey,
          );
        } finally {
          material.zeroize();
        }
      }
      plain = await crypto.decrypt(
        box: EncryptedBox.fromJson(envelope['box'] as Map<String, dynamic>),
        key: backupKey,
        aad: _aad(legacy ? 'auto_backup:v1' : 'auto_backup:v2'),
      );
      return jsonDecode(utf8.decode(plain)) as Map<String, dynamic>;
    } finally {
      if (plain != null) crypto.zeroize(plain);
      if (backupKey != null) crypto.zeroize(backupKey);
    }
  }

  Future<String> _wrapAutoBackupKey(
    Uint8List masterKey,
    Uint8List userKey,
  ) async {
    final backupKey = await crypto.deriveAutoBackupKey(masterKey);
    try {
      final wrapped = await crypto.wrapKey(
        targetKey: backupKey,
        wrappingKey: userKey,
        aad: _aad('auto_backup_key:v2'),
      );
      return wrapped.toEncodedString();
    } finally {
      crypto.zeroize(backupKey);
    }
  }

  Future<Map<String, dynamic>> exportBackupSnapshot() async {
    _assertUnlocked();
    if (_corruptedItemIds.isNotEmpty) {
      throw StateError('有损坏的条目，无法生成完整备份');
    }
    final vaults = _vaults.toList();
    final folders = Map.of(_foldersById);
    final items = <Map<String, dynamic>>[];
    for (final item in listAllItems()) {
      final attachments = <Map<String, String>>[];
      for (final attachment in item.payload.attachments) {
        final bytes = await readAttachmentBytes(attachment.id);
        try {
          attachments.add({
            'fileName': attachment.fileName,
            'mimeType': attachment.mimeType,
            'bytes': base64Encode(bytes),
          });
        } finally {
          crypto.zeroize(bytes);
        }
      }
      items.add({
        'vaultId': item.vaultId,
        'folderId': item.folderId,
        'type': item.type.code,
        'isFavorite': item.isFavorite,
        'createdAt': item.createdAt.toUtc().toIso8601String(),
        'updatedAt': item.updatedAt.toUtc().toIso8601String(),
        'deletedAt': item.deletedAt?.toUtc().toIso8601String(),
        'payload': item.payload.copyWith(attachments: const []).toJson(),
        'attachments': attachments,
      });
    }
    final request = {
      'vaults': [
        for (final vault in vaults) {'id': vault.id, 'name': vault.name},
      ],
      'folders': [
        for (final folder in folders.values)
          {
            'id': folder.id,
            'vaultId': folder.vaultId,
            'parentId': folder.parentId,
            'name': folder.name,
          },
      ],
      'items': items,
    };
    final native = crypto is DartCryptoEngine
        ? (crypto as DartCryptoEngine).nativeCore
        : null;
    if (native != null) return native.buildBackupSnapshot(request);

    String? folderInVault(String? id, String vaultId) =>
        folders[id]?.vaultId == vaultId ? id : null;
    return {
      'version': 3,
      'vaults': request['vaults'],
      'folders': [
        for (final folder in folders.values)
          {
            'id': folder.id,
            'vaultId': folder.vaultId,
            'parentId': folderInVault(folder.parentId, folder.vaultId),
            'name': folder.name,
          },
      ],
      'items': [
        for (final item in items)
          {
            ...item,
            'folderId': folderInVault(
              item['folderId'] as String?,
              item['vaultId'] as String,
            ),
          },
      ],
    };
  }

  Future<int> restoreBackupSnapshot(Map<String, dynamic> snapshot) async {
    _assertUnlocked();
    final sessionKey = _userKey;
    if (snapshot['version'] != 3) throw const FormatException('备份版本无效');
    final vaults = (snapshot['vaults'] as List).cast<Map<String, dynamic>>();
    final folders = (snapshot['folders'] as List).cast<Map<String, dynamic>>();
    final items = (snapshot['items'] as List).cast<Map<String, dynamic>>();
    final vaultIds = {for (final v in vaults) v['id'] as String: _uuid.v4()};
    final folderIds = {for (final f in folders) f['id'] as String: _uuid.v4()};
    final stagedKeys = <String, Uint8List>{};
    final stagedVaults = <VaultSummary>[];
    final stagedFolders = <String, VaultFolder>{};
    final stagedItems = <String, VaultItem>{};
    if (vaultIds.length != vaults.length ||
        folderIds.length != folders.length ||
        folders.any((f) => !vaultIds.containsKey(f['vaultId'])) ||
        items.any((i) => !vaultIds.containsKey(i['vaultId']))) {
      throw const FormatException('备份的保险库或文件夹引用无效');
    }

    final db = await database.open();
    Future<void> restore(
      Future<void> Function(Map<String, Object?>) writeVault,
      Future<void> Function(Map<String, Object?>) writeFolder,
      Future<void> Function(
        VaultItem,
        Map<String, Object?>,
        List<Map<String, Object?>>,
      )
      writeItem,
    ) async {
      for (final raw in vaults) {
        final sourceId = raw['id'] as String;
        final id = vaultIds[sourceId]!;
        if (!identical(_userKey, sessionKey)) throw StateError('恢复时保险库已锁定');
        final key = crypto.generateRandomBytes(32);
        stagedKeys[id] = key;
        stagedVaults.add(
          await _insertVault(writeVault, id, raw['name'] as String, key),
        );
        final sourceFolders = {
          for (final f in folders.where((f) => f['vaultId'] == sourceId))
            f['id'],
        };
        for (final folder in folders.where((f) => f['vaultId'] == sourceId)) {
          final newId = folderIds[folder['id']]!;
          final parent = folder['parentId'];
          if (parent != null && !sourceFolders.contains(parent)) {
            throw const FormatException('备份的上级文件夹不存在');
          }
          stagedFolders[newId] = await _insertFolder(
            writeFolder,
            newId,
            id,
            key,
            folder['name'] as String,
            folderIds[parent],
          );
        }
        for (final rawItem in items.where((i) => i['vaultId'] == sourceId)) {
          final folder = rawItem['folderId'];
          if (folder != null && !sourceFolders.contains(folder)) {
            throw const FormatException('备份条目的文件夹不存在');
          }
          final item = VaultItem(
            id: _uuid.v4(),
            vaultId: id,
            folderId: folderIds[folder],
            type: VaultItemType.fromCode(rawItem['type'] as int),
            payload: VaultItemPayload.fromJson(
              rawItem['payload'] as Map<String, dynamic>,
            ).copyWith(attachments: const []),
            isFavorite: rawItem['isFavorite'] as bool,
            createdAt: DateTime.parse(rawItem['createdAt'] as String),
            updatedAt: DateTime.parse(rawItem['updatedAt'] as String),
            deletedAt: rawItem['deletedAt'] == null
                ? null
                : DateTime.parse(rawItem['deletedAt'] as String),
          );
          final attachments =
              <({String fileName, String mimeType, Uint8List bytes})>[];
          try {
            for (final rawAtt
                in (rawItem['attachments'] as List)
                    .cast<Map<String, dynamic>>()) {
              attachments.add((
                fileName: rawAtt['fileName'] as String,
                mimeType: rawAtt['mimeType'] as String,
                bytes: base64Decode(rawAtt['bytes'] as String),
              ));
            }
            stagedItems.addAll(
              await _importItems(writeItem, id, key, [
                (item: item, rawAttachments: attachments),
              ]),
            );
          } finally {
            for (final attachment in attachments) {
              crypto.zeroize(attachment.bytes);
            }
          }
        }
      }
      if (!identical(_userKey, sessionKey)) throw StateError('恢复时保险库已锁定');
    }

    try {
      if (database.useRustItems) {
        await database.rustItemTransaction(
          db,
          (txn) => restore(
            txn.writeVault,
            txn.writeFolder,
            (_, row, attachments) => txn.writeImportedItem(row, attachments),
          ),
        );
      } else {
        await db.transaction(
          (txn) => restore(
            (row) => txn.insert('vaults', row),
            (row) => txn.insert('folders', row),
            (item, row, attachments) =>
                _writeImportedItem(txn, item, row, attachments),
          ),
        );
      }
    } catch (_) {
      for (final key in stagedKeys.values) {
        crypto.zeroize(key);
      }
      rethrow;
    }
    if (!identical(_userKey, sessionKey)) {
      for (final key in stagedKeys.values) {
        crypto.zeroize(key);
      }
      return stagedItems.length;
    }
    _vaultKeys.addAll(stagedKeys);
    _vaults.addAll(stagedVaults);
    _foldersById.addAll(stagedFolders);
    _itemsById.addAll(stagedItems);
    return stagedItems.length;
  }

  Future<void> resetRecentTemplates() =>
      _writeMetaValue(_metaRecentTemplates, null);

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
    final kdfParams =
        kdfParamsOverride ??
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
    final recoveryEncKey = await crypto.deriveRecoveryEncryptionKey(
      recoveryKeyRaw,
    );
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

      await database.commitKeyMetadata(
        db,
        expected: {_metaWrappedUserKey: null},
        updates: {
          _metaKdfParams: jsonEncode(kdfParams.toJson()),
          _metaWrappedUserKey: wrappedUserKey.toEncodedString(),
          _metaWrappedAutoBackupKey: await _wrapAutoBackupKey(
            masterMaterial.masterEncryptionKey,
            userKey,
          ),
          _metaRecoveryWrappedUserKey: recoveryWrappedUserKey.toEncodedString(),
          _metaAuthKeyCheck: base64Encode(authCheck),
          _metaIdentityPublicKeys: identityPublicJson,
          _metaWrappedIdentityPrivateKeys: wrappedIdentityPrivate
              .toEncodedString(),
        },
        initialVault: {
          'id': defaultVaultId,
          'encrypted_name': encryptedVaultName.toEncodedString(),
          'encrypted_vault_key': wrappedVaultKey.toEncodedString(),
          'key_version': 1,
          'is_default': 1,
          'created_at': nowMs,
          'updated_at': nowMs,
        },
      );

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
      if (!meta.containsKey(_metaWrappedAutoBackupKey)) {
        try {
          final wrapped = await _wrapAutoBackupKey(
            masterMaterial.masterEncryptionKey,
            userKey,
          );
          await database.commitKeyMetadata(
            db,
            expected: {_metaWrappedUserKey: wrappedUserKeyStr},
            updates: {_metaWrappedAutoBackupKey: wrapped},
          );
        } catch (_) {
          crypto.zeroize(userKey);
          rethrow;
        }
      }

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
    await database.writeMetadata(
      db,
      _metaWrappedCloudSyncKey,
      wrapped.toEncodedString(),
    );
  }

  Future<bool> cloudPasswordRotationPending() async =>
      (await _readMetaMap(await database.open()))
          .containsKey(_metaCloudRotationPending);

  Future<void> finishCloudPasswordRotation() =>
      _writeMetaValue(_metaCloudRotationPending, null);

  Future<void> verifyMasterPassword(String password) async {
    _assertUnlocked();
    final meta = await _readMetaMap(await database.open());
    await _verifyMasterPassword(
      password,
      KdfParams.fromJson(
        jsonDecode(meta[_metaKdfParams]!) as Map<String, dynamic>,
      ),
      meta[_metaWrappedUserKey]!,
      enforceMinKdfParams: true,
    );
  }

  Future<void> _verifyMasterPassword(
    String password,
    KdfParams kdf,
    String wrappedUserKey, {
    required bool enforceMinKdfParams,
  }) async {
    final oldMaterial = await crypto.deriveMasterKeyMaterial(
      masterPassword: password,
      params: kdf,
      enforceMinParams: enforceMinKdfParams,
    );
    try {
      // 验证当前密码正确
      final checkKey = await crypto.unwrapKey(
        wrappedKey: EncryptedBox.fromEncodedString(wrappedUserKey),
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
  }

  /// 修改主密码（仅用新 MEK 重新封装 UserKey，无需重加密全部条目）
  Future<void> changeMasterPassword({
    required String currentPassword,
    required String newPassword,
    bool enforceMinKdfParams = true,
    Future<void> Function()? rotateCloudPassword,
  }) async {
    _assertUnlocked();
    if (newPassword == currentPassword) {
      throw const FormatException('新主密码应与当前主密码不同');
    }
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
    await _verifyMasterPassword(
      currentPassword,
      oldKdf,
      meta[_metaWrappedUserKey]!,
      enforceMinKdfParams: enforceMinKdfParams,
    );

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

      if (rotateCloudPassword != null) await rotateCloudPassword();
      _assertUnlocked();
      await database.commitKeyMetadata(
        db,
        expected: {_metaWrappedUserKey: meta[_metaWrappedUserKey]},
        updates: {
          _metaWrappedAutoBackupKey: await _wrapAutoBackupKey(
            newMaterial.masterEncryptionKey,
            _userKey!,
          ),
          _metaKdfParams: jsonEncode(newKdf.toJson()),
          _metaWrappedUserKey: newWrappedUserKey.toEncodedString(),
          _metaAuthKeyCheck: base64Encode(newAuthCheck),
        },
      );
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
    bool rotateCloudPasswordAfterRecovery = false,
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
    final recoveryEncKey = await crypto.deriveRecoveryEncryptionKey(
      rawRecoveryKey,
    );
    Uint8List? recoveredUserKey;
    MasterKeyMaterial? newMaterial;
    try {
      recoveredUserKey = await crypto.unwrapKey(
        wrappedKey: EncryptedBox.fromEncodedString(recoveryWrappedStr),
        wrappingKey: recoveryEncKey,
        aad: _aad('recovery_user_key'),
      );

      final oldKdf = KdfParams.fromJson(
        jsonDecode(kdfJson) as Map<String, dynamic>,
      );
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

      await database.commitKeyMetadata(
        db,
        expected: {
          _metaWrappedUserKey: meta[_metaWrappedUserKey],
          _metaRecoveryWrappedUserKey: recoveryWrappedStr,
        },
        updates: {
          if (rotateCloudPasswordAfterRecovery) _metaCloudRotationPending: '1',
          _metaWrappedAutoBackupKey: await _wrapAutoBackupKey(
            newMaterial.masterEncryptionKey,
            recoveredUserKey,
          ),
          _metaKdfParams: jsonEncode(newKdf.toJson()),
          _metaWrappedUserKey: newWrappedUserKey.toEncodedString(),
          _metaAuthKeyCheck: base64Encode(newAuthCheck),
        },
      );

      lock();
      _userKey = Uint8List.fromList(recoveredUserKey);
      _sessionMasterPassword = newMasterPassword;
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
  /// - 若用户在旧设备上已通过生物识别解锁但忘记主密码，可传 `currentPassword: null`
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
    final recoveryEncKey = await crypto.deriveRecoveryEncryptionKey(
      recoveryKeyRaw,
    );
    try {
      final recoveryWrappedUserKey = await crypto.wrapKey(
        targetKey: _userKey!,
        wrappingKey: recoveryEncKey,
        aad: _aad('recovery_user_key'),
      );
      await database.writeMetadata(
        db,
        _metaRecoveryWrappedUserKey,
        recoveryWrappedUserKey.toEncodedString(),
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
    try {
      final db = await database.open();
      final vault = await _insertVault(
        (row) => database.insertVault(db, row),
        vaultId,
        trimmed,
        vaultKey,
      );
      _vaultKeys[vaultId] = vaultKey;
      _vaults.add(vault);
      return vault;
    } catch (_) {
      crypto.zeroize(vaultKey);
      rethrow;
    }
  }

  Future<VaultSummary> _insertVault(
    Future<void> Function(Map<String, Object?>) insert,
    String vaultId,
    String name,
    Uint8List vaultKey,
  ) async {
    final nowMs = DateTime.now().toUtc().millisecondsSinceEpoch;
    final wrappedVaultKey = await crypto.wrapKey(
      targetKey: vaultKey,
      wrappingKey: _userKey!,
      aad: _aad('vault_key:$vaultId'),
    );
    final encName = await crypto.encrypt(
      plaintext: Uint8List.fromList(utf8.encode(name)),
      key: vaultKey,
      aad: _aad('vault_name:$vaultId'),
    );

    await insert({
      'id': vaultId,
      'encrypted_name': encName.toEncodedString(),
      'encrypted_vault_key': wrappedVaultKey.toEncodedString(),
      'key_version': 1,
      'is_default': 0,
      'created_at': nowMs,
      'updated_at': nowMs,
    });

    return VaultSummary(
      id: vaultId,
      name: name,
      isDefault: false,
      createdAt: DateTime.fromMillisecondsSinceEpoch(nowMs, isUtc: true),
      updatedAt: DateTime.fromMillisecondsSinceEpoch(nowMs, isUtc: true),
    );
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
    final encoded = encName.toEncodedString();
    if (database.useRustItems) {
      await database.rustItemTransaction(
        db,
        (txn) => txn.writeStructure('rename_vault', {
          'id': vaultId,
          'name': encoded,
          'updated_at': nowMs,
        }),
      );
    } else {
      await db.update(
        'vaults',
        {'encrypted_name': encoded, 'updated_at': nowMs},
        where: 'id = ?',
        whereArgs: [vaultId],
      );
    }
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
    if (database.useRustItems) {
      await database.rustItemTransaction(
        db,
        (txn) => txn.writeStructure('delete_vault', {'id': vaultId}),
      );
    } else {
      await db.transaction((txn) async {
        final rows = await txn.query(
          'items',
          columns: ['id'],
          where: 'vault_id = ?',
          whereArgs: [vaultId],
        );
        for (final row in rows) {
          await _purgeItem(txn, row['id'] as String);
        }
        await txn.delete('vaults', where: 'id = ?', whereArgs: [vaultId]);
      });
    }
    final key = _vaultKeys.remove(vaultId);
    if (key != null) crypto.zeroize(key);
    _vaults.removeWhere((v) => v.id == vaultId);
    _foldersById.removeWhere((_, f) => f.vaultId == vaultId);
    _itemsById.removeWhere((_, item) => item.vaultId == vaultId);
    if (!database.useRustItems) {
      await _recordSyncTombstone(_metaDeletedVaultIds, vaultId);
    }
  }

  static const _metaDeletedVaultIds = 'sync_deleted_vault_ids';
  static const _metaDeletedFolderIds = 'sync_deleted_folder_ids';

  Future<Set<String>> _readSyncTombstones(String metaKey) async {
    _assertUnlocked();
    final raw = await _readMetaValue(metaKey);
    if (raw == null || raw.isEmpty) return <String>{};
    try {
      final decoded = jsonDecode(raw);
      if (decoded is List) {
        return decoded.whereType<String>().toSet();
      }
    } catch (_) {}
    return <String>{};
  }

  Future<void> _writeSyncTombstones(String metaKey, Set<String> ids) async {
    final db = await database.open();
    if (database.useRustItems) {
      await database.rustItemTransaction(
        db,
        (txn) => txn.writeStructure('tombstones', {
          'vault': metaKey == _metaDeletedVaultIds,
          'ids': ids.toList(),
        }),
      );
      return;
    }
    final sorted = ids.toList()..sort();
    await db.insert('local_meta', {
      'key': metaKey,
      'value': jsonEncode(sorted),
    }, conflictAlgorithm: ConflictAlgorithm.replace);
  }

  Future<void> _recordSyncTombstone(String metaKey, String id) async {
    final ids = await _readSyncTombstones(metaKey);
    if (ids.add(id)) {
      await _writeSyncTombstones(metaKey, ids);
    }
  }

  Future<Set<String>> listDeletedVaultIds() =>
      _readSyncTombstones(_metaDeletedVaultIds);

  Future<Set<String>> listDeletedFolderIds() =>
      _readSyncTombstones(_metaDeletedFolderIds);

  Future<void> applyDeletedVaultIds(Iterable<String> ids) async {
    _assertUnlocked();
    if (ids.isEmpty) return;
    final existing = await listDeletedVaultIds();
    var changed = false;
    for (final id in ids) {
      if (existing.add(id)) changed = true;
      final target = _vaults.where((v) => v.id == id).firstOrNull;
      if (target != null && !target.isDefault && _vaults.length > 1) {
        await deleteVault(id);
      }
    }
    if (changed) {
      await _writeSyncTombstones(_metaDeletedVaultIds, existing);
    }
  }

  Future<void> applyDeletedFolderIds(Iterable<String> ids) async {
    _assertUnlocked();
    if (ids.isEmpty) return;
    final existing = await listDeletedFolderIds();
    var changed = false;
    for (final id in ids) {
      if (existing.add(id)) changed = true;
      if (_foldersById.containsKey(id)) {
        await deleteFolder(id);
      }
    }
    if (changed) {
      await _writeSyncTombstones(_metaDeletedFolderIds, existing);
    }
  }

  /// 云同步专用：按远端指定 ID 创建或更新非默认保险库，保留原始 ID 以保证多设备一致性
  Future<VaultSummary> ensureSyncedVault({
    required String id,
    required String name,
    DateTime? createdAt,
    DateTime? updatedAt,
  }) async {
    _assertUnlocked();
    final trimmed = name.trim().isEmpty ? '已同步保险库' : name.trim();
    final existingIdx = _vaults.indexWhere((v) => v.id == id);
    if (existingIdx >= 0) {
      final existing = _vaults[existingIdx];
      if (trimmed != existing.name &&
          (updatedAt == null || updatedAt.isAfter(existing.updatedAt))) {
        await renameVault(id, trimmed);
      }
      return _vaults.firstWhere((v) => v.id == id);
    }
    final vaultKey = crypto.generateRandomBytes(32);
    try {
      final db = await database.open();
      final vault = await _insertVault(
        (row) => database.insertVault(db, row),
        id,
        trimmed,
        vaultKey,
      );
      _vaultKeys[id] = vaultKey;
      _vaults.add(vault);
      return vault;
    } catch (_) {
      crypto.zeroize(vaultKey);
      rethrow;
    }
  }

  /// 云同步专用：按远端指定 ID 创建或更新文件夹（需先保证所属保险库已存在）
  Future<VaultFolder?> ensureSyncedFolder({
    required String id,
    required String vaultId,
    required String name,
    String? parentId,
  }) async {
    _assertUnlocked();
    final vaultKey = _vaultKeys[vaultId];
    if (vaultKey == null) return null;
    final trimmed = name.trim().isEmpty ? '未命名文件夹' : name.trim();
    final existing = _foldersById[id];
    if (existing != null) {
      if (existing.name != trimmed) {
        await renameFolder(id, trimmed);
      }
      if (existing.parentId != parentId) {
        final db = await database.open();
        if (database.useRustItems) {
          await database.rustItemTransaction(
            db,
            (txn) => txn.writeStructure('reparent_folder', {
              'id': id,
              'parent_id': parentId,
            }),
          );
        } else {
          await db.update(
            'folders',
            {'parent_id': parentId},
            where: 'id = ?',
            whereArgs: [id],
          );
        }
        _foldersById[id] = VaultFolder(
          id: existing.id,
          vaultId: existing.vaultId,
          parentId: parentId,
          name: _foldersById[id]?.name ?? trimmed,
          createdAt: existing.createdAt,
        );
      }
      return _foldersById[id];
    }
    final db = await database.open();
    final folder = await _insertFolder(
      (row) => database.insertFolder(db, row),
      id,
      vaultId,
      vaultKey,
      trimmed,
      parentId,
    );
    _foldersById[folder.id] = folder;
    return folder;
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
    final db = await database.open();
    final folder = await _insertFolder(
      (row) => database.insertFolder(db, row),
      _uuid.v4(),
      vaultId,
      vaultKey,
      name.trim(),
      parentId,
    );
    _foldersById[folder.id] = folder;
    return folder;
  }

  Future<VaultFolder> _insertFolder(
    Future<void> Function(Map<String, Object?>) insert,
    String folderId,
    String vaultId,
    Uint8List vaultKey,
    String name,
    String? parentId,
  ) async {
    final nowMs = DateTime.now().toUtc().millisecondsSinceEpoch;
    final encName = await crypto.encrypt(
      plaintext: Uint8List.fromList(utf8.encode(name)),
      key: vaultKey,
      aad: _aad('folder_name:$vaultId:$folderId'),
    );
    await insert({
      'id': folderId,
      'vault_id': vaultId,
      'parent_id': parentId,
      'encrypted_name': encName.toEncodedString(),
      'created_at': nowMs,
    });
    return VaultFolder(
      id: folderId,
      vaultId: vaultId,
      parentId: parentId,
      name: name,
      createdAt: DateTime.fromMillisecondsSinceEpoch(nowMs, isUtc: true),
    );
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
    final encoded = encName.toEncodedString();
    if (database.useRustItems) {
      await database.rustItemTransaction(
        db,
        (txn) => txn.writeStructure('rename_folder', {
          'id': folderId,
          'name': encoded,
        }),
      );
    } else {
      await db.update(
        'folders',
        {'encrypted_name': encoded},
        where: 'id = ?',
        whereArgs: [folderId],
      );
    }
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
    final sessionKey = _userKey;
    final db = await database.open();
    if (database.useRustItems) {
      final stagedItems = await database.rustItemTransaction(db, (txn) async {
        final affected = _itemsById.values
            .where((item) => item.folderId == folderId)
            .toList();
        final staged = <String, VaultItem>{};
        await txn.writeStructure('delete_folder', {'id': folderId});
        for (final item in affected) {
          final key = _vaultKeys[item.vaultId];
          if (key == null) throw StateError('所属保险库未解锁');
          final updated = _prepareEffectiveItem(
            item.copyWith(clearFolderId: true),
          );
          await txn.writeItem(await _encryptItemRow(updated, key));
          staged[item.id] = updated;
        }
        if (!identical(_userKey, sessionKey)) throw StateError('删除文件夹时保险库已锁定');
        return staged;
      });
      if (identical(_userKey, sessionKey)) {
        _foldersById.remove(folderId);
        _itemsById.addAll(stagedItems);
      }
      return;
    }
    await db.delete('folders', where: 'id = ?', whereArgs: [folderId]);
    _foldersById.remove(folderId);
    await _recordSyncTombstone(_metaDeletedFolderIds, folderId);
    // 将属于该文件夹的条目移出文件夹
    final affected = _itemsById.values
        .where((i) => i.folderId == folderId)
        .toList();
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
      await upsertItem(
        item.copyWith(payload: item.payload.copyWith(tags: newTags)),
      );
    }
  }

  Future<void> deleteTag(String tag) async {
    _assertUnlocked();
    final affected = _itemsById.values
        .where((i) => i.payload.tags.contains(tag))
        .toList();
    for (final item in affected) {
      final newTags = item.payload.tags.where((t) => t != tag).toList();
      await upsertItem(
        item.copyWith(payload: item.payload.copyWith(tags: newTags)),
      );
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
      final encodedBlob = Uint8List.fromList(
        utf8.encode(encBlobBox.toEncodedString()),
      );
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

      final attachmentRow = {
        'id': attachmentId,
        'vault_id': item.vaultId,
        'item_id': itemId,
        'encrypted_key': wrappedKey.toEncodedString(),
        'encrypted_meta': encMeta.toEncodedString(),
        'encrypted_blob': encodedBlob,
        'ciphertext_sha256': shaHex,
        'byte_size': plaintextBytes.length,
        'created_at': now.millisecondsSinceEpoch,
      };

      final updatedAttachments = [...item.payload.attachments, meta];
      await _upsertItem(
        item.copyWith(
          payload: item.payload.copyWith(attachments: updatedAttachments),
        ),
        attachmentToInsert: attachmentRow,
      );
      return meta;
    } finally {
      crypto.zeroize(attKey);
    }
  }

  Future<Uint8List> readAttachmentBytes(String attachmentId) async {
    _assertUnlocked();
    final db = await database.open();
    final row = await database.readAttachment(db, attachmentId);
    if (row == null) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidFormat,
        '附件不存在',
      );
    }
    final vaultId = row.vaultId;
    final itemId = row.itemId;
    final vaultKey = _vaultKeys[vaultId];
    if (vaultKey == null) throw StateError('所属保险库未解锁');

    final attKey = await crypto.unwrapKey(
      wrappedKey: EncryptedBox.fromEncodedString(row.encryptedKey),
      wrappingKey: vaultKey,
      aad: _aad('att_key:$vaultId:$itemId:$attachmentId'),
    );
    try {
      final box = EncryptedBox.fromEncodedString(utf8.decode(row.blob));
      return await crypto.decrypt(
        box: box,
        key: attKey,
        aad: _aad('att_blob:$vaultId:$itemId:$attachmentId'),
      );
    } finally {
      crypto.zeroize(attKey);
    }
  }

  /// 检查本地 SQLite 是否已缓存指定附件的加密本体
  Future<bool> hasAttachmentBlob(String attachmentId) async {
    _assertUnlocked();
    final db = await database.open();
    return database.hasAttachment(db, attachmentId);
  }

  /// 云同步专用：将远端拉取并解密后的附件本体按原 attachmentId 重新使用本地保险库密钥加密落盘
  Future<void> saveSyncedAttachment({
    required String vaultId,
    required String itemId,
    required AttachmentMeta meta,
    required Uint8List plaintextBytes,
  }) async {
    _assertUnlocked();
    final vaultKey = _vaultKeys[vaultId];
    if (vaultKey == null) throw StateError('所属保险库未解锁');
    if (!_itemsById.containsKey(itemId)) return;

    final attKey = crypto.generateRandomBytes(32);
    try {
      final wrappedKey = await crypto.wrapKey(
        targetKey: attKey,
        wrappingKey: vaultKey,
        aad: _aad('att_key:$vaultId:$itemId:${meta.id}'),
      );
      final encBlobBox = await crypto.encrypt(
        plaintext: plaintextBytes,
        key: attKey,
        aad: _aad('att_blob:$vaultId:$itemId:${meta.id}'),
      );
      final encodedBlob = Uint8List.fromList(
        utf8.encode(encBlobBox.toEncodedString()),
      );
      final shaHex = base64Encode(await crypto.sha256(encodedBlob));
      final encMeta = await crypto.encrypt(
        plaintext: Uint8List.fromList(utf8.encode(jsonEncode(meta.toJson()))),
        key: attKey,
        aad: _aad('att_meta:$vaultId:$itemId:${meta.id}'),
      );
      final db = await database.open();
      final row = {
        'id': meta.id,
        'vault_id': vaultId,
        'item_id': itemId,
        'encrypted_key': wrappedKey.toEncodedString(),
        'encrypted_meta': encMeta.toEncodedString(),
        'encrypted_blob': encodedBlob,
        'ciphertext_sha256': shaHex,
        'byte_size': plaintextBytes.length,
        'created_at': meta.createdAt.toUtc().millisecondsSinceEpoch,
      };
      if (database.useRustItems) {
        await database.rustItemTransaction(
          db,
          (txn) => txn.writeAttachment(row, replace: true),
        );
      } else {
        await db.insert(
          'attachments',
          row,
          conflictAlgorithm: ConflictAlgorithm.replace,
        );
      }
    } finally {
      crypto.zeroize(attKey);
    }
  }

  Future<void> deleteAttachment(String itemId, String attachmentId) async {
    _assertUnlocked();
    final item = _itemsById[itemId];
    if (item == null) return;
    final remaining = item.payload.attachments
        .where((a) => a.id != attachmentId)
        .toList();
    await _upsertItem(
      item.copyWith(payload: item.payload.copyWith(attachments: remaining)),
      attachmentToDelete: attachmentId,
    );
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

  Future<VaultItem> upsertItem(VaultItem item) => _upsertItem(item);

  Future<VaultItem> _upsertItem(
    VaultItem item, {
    Map<String, Object?>? attachmentToInsert,
    String? attachmentToDelete,
  }) async {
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
    if (database.useRustItems) {
      if (attachmentToInsert == null && attachmentToDelete == null) {
        await database.writeRustItem(db, rowMap);
      } else {
        await database.rustItemTransaction(db, (txn) async {
          await txn.writeItem(rowMap);
          if (attachmentToInsert != null) {
            await txn.writeAttachment(attachmentToInsert);
          }
          if (attachmentToDelete != null) {
            await txn.deleteAttachment(item.id, attachmentToDelete);
          }
        });
      }
    } else {
      await db.transaction((txn) async {
        await _writeItem(txn, effectiveItem, rowMap);
        if (attachmentToInsert != null) {
          await txn.insert('attachments', attachmentToInsert);
        }
        if (attachmentToDelete != null) {
          await txn.delete(
            'attachments',
            where: 'id = ? AND item_id = ?',
            whereArgs: [attachmentToDelete, item.id],
          );
        }
      });
    }

    _itemsById[effectiveItem.id] = effectiveItem;
    return effectiveItem;
  }

  Future<void> _writeItem(
    Transaction txn,
    VaultItem item,
    Map<String, Object?> row,
  ) async {
    final purged = await txn.query(
      'purged_items',
      where: 'id = ?',
      whereArgs: [item.id],
      limit: 1,
    );
    if (purged.isNotEmpty) throw StateError('条目已彻底删除，请重新同步');
    final updated = await txn.update(
      'items',
      row,
      where: 'id = ?',
      whereArgs: [item.id],
    );
    if (updated == 0) await txn.insert('items', row);
    await txn.insert('sync_outbox', {
      'entity_type': 'item',
      'entity_id': item.id,
      'operation': 'UPSERT',
      'base_revision': item.revision,
      'queued_at': DateTime.now().toUtc().millisecondsSinceEpoch,
    });
  }

  /// 事务级原子批量导入（支持中途取消并完整回滚，绝不破坏现有保险库数据）
  Future<int> importBatchAtomically({
    required String vaultId,
    required List<
      ({
        VaultItem item,
        List<({String fileName, String mimeType, Uint8List bytes})>
        rawAttachments,
      })
    >
    entries,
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

    final sessionKey = _userKey;
    final db = await database.open();
    final stagedItems = database.useRustItems
        ? await database.rustItemTransaction(db, (txn) async {
            void checkSession() {
              if (!identical(_userKey, sessionKey)) {
                throw StateError('导入时保险库已锁定');
              }
            }

            final items = await _importItems(
              (_, item, attachments) async {
                checkSession();
                await txn.writeImportedItem(item, attachments);
              },
              vaultId,
              vaultKey,
              entries,
              isCancelled: isCancelled,
              onProgress: onProgress,
            );
            if (isCancelled?.call() ?? false) {
              throw const ImportCancelledException();
            }
            checkSession();
            return items;
          })
        : await db.transaction(
            (txn) => _importItems(
              (item, row, attachments) =>
                  _writeImportedItem(txn, item, row, attachments),
              vaultId,
              vaultKey,
              entries,
              isCancelled: isCancelled,
              onProgress: onProgress,
            ),
          );
    if (database.useRustItems && !identical(_userKey, sessionKey)) {
      return stagedItems.length;
    }
    _itemsById.addAll(stagedItems);
    return stagedItems.length;
  }

  Future<Map<String, VaultItem>> _importItems(
    Future<void> Function(
      VaultItem,
      Map<String, Object?>,
      List<Map<String, Object?>>,
    )
    write,
    String vaultId,
    Uint8List vaultKey,
    List<
      ({
        VaultItem item,
        List<({String fileName, String mimeType, Uint8List bytes})>
        rawAttachments,
      })
    >
    entries, {
    bool Function()? isCancelled,
    void Function(int done, int total)? onProgress,
  }) async {
    final stagedItems = <String, VaultItem>{};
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
          final encodedBlob = Uint8List.fromList(
            utf8.encode(encBlobBox.toEncodedString()),
          );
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
            plaintext: Uint8List.fromList(
              utf8.encode(jsonEncode(meta.toJson())),
            ),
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

      await write(effective, itemRow, pendingAttRows);

      stagedItems[effective.id] = effective;
      onProgress?.call(i + 1, entries.length);
    }
    return stagedItems;
  }

  Future<void> _writeImportedItem(
    Transaction txn,
    VaultItem item,
    Map<String, Object?> row,
    List<Map<String, Object?>> attachments,
  ) async {
    await _writeItem(txn, item, row);
    for (final attachment in attachments) {
      await txn.insert(
        'attachments',
        attachment,
        conflictAlgorithm: ConflictAlgorithm.replace,
      );
    }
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

  Future<void> permanentlyDeleteItem(String itemId) =>
      applyPurgedItems([itemId]);

  Future<void> emptyTrash({String? vaultId}) async {
    _assertUnlocked();
    final toDelete = _itemsById.values
        .where((i) => i.isDeleted && (vaultId == null || i.vaultId == vaultId))
        .map((i) => i.id)
        .toList();
    await applyPurgedItems(toDelete);
  }

  Future<Set<String>> listPurgedItemIds() async {
    _assertUnlocked();
    return database.readPurgedIds(await database.open());
  }

  Future<void> applyPurgedItems(Iterable<String> ids) async {
    _assertUnlocked();
    final itemIds = ids.toList();
    if (itemIds.isEmpty) return;
    final db = await database.open();
    if (database.useRustItems) {
      await database.purgeRustItems(db, itemIds);
    } else {
      await db.transaction((txn) async {
        for (final id in itemIds) {
          await _purgeItem(txn, id);
        }
      });
    }
    for (final id in itemIds) {
      _itemsById.remove(id);
    }
  }

  Future<void> _purgeItem(Transaction txn, String id) async {
    await txn.insert('purged_items', {
      'id': id,
    }, conflictAlgorithm: ConflictAlgorithm.ignore);
    await txn.delete(
      'sync_outbox',
      where: "entity_type = 'item' AND entity_id = ?",
      whereArgs: [id],
    );
    await txn.delete('items', where: 'id = ?', whereArgs: [id]);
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
            !item.payload.passwordHistory.any(
              (h) => h.password == existing.payload.password,
            ))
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

    final payloadBytes = Uint8List.fromList(
      utf8.encode(jsonEncode(envelopeJson)),
    );

    try {
      if (database.useRustItems) {
        final sealed = RustVaultCrypto.open().sealItem(
          vaultId: effectiveItem.vaultId,
          itemId: effectiveItem.id,
          vaultKey: vaultKey,
          payloadJson: payloadBytes,
          algorithmId: 1,
        );
        return {
          'id': effectiveItem.id,
          'vault_id': effectiveItem.vaultId,
          'encrypted_item_key': sealed.encryptedItemKey,
          'encrypted_payload': sealed.encryptedPayload,
          'aad_version': sealed.aadVersion,
          'revision': effectiveItem.revision,
          'created_at': effectiveItem.createdAt.millisecondsSinceEpoch,
          'updated_at': effectiveItem.updatedAt.millisecondsSinceEpoch,
        };
      }
      final itemDek = crypto.generateRandomBytes(32);
      try {
        final wrappedDek = await crypto.wrapKey(
          targetKey: itemDek,
          wrappingKey: vaultKey,
          aad: _aad('item_key:${effectiveItem.vaultId}:${effectiveItem.id}'),
        );
        final encryptedPayload = await crypto.encrypt(
          plaintext: payloadBytes,
          key: itemDek,
          aad: _aad(
            'item_payload:${effectiveItem.vaultId}:${effectiveItem.id}',
          ),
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
      }
    } finally {
      crypto.zeroize(payloadBytes);
    }
  }

  Future<Map<String, String>> _readMetaMap(DatabaseExecutor db) =>
      database.readMetadata(db);

  Future<void> _loadAllData(Database db) async {
    final contents = await database.readContents(db);
    for (final row in contents.vaults) {
      final vaultId = row['id'] as String;
      final wrappedVaultKey = EncryptedBox.fromEncodedString(
        row['encrypted_vault_key'] as String,
      );
      final vaultKey = await crypto.unwrapKey(
        wrappedKey: wrappedVaultKey,
        wrappingKey: _userKey!,
        aad: _aad('vault_key:$vaultId'),
      );
      final encName = EncryptedBox.fromEncodedString(
        row['encrypted_name'] as String,
      );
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

    for (final row in contents.folders) {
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

    if (contents.items.length >= 16 && crypto is DartCryptoEngine) {
      final rows = contents.items
          .map((row) => Map<String, Object?>.of(row))
          .toList(growable: false);
      final keyCopies = <String, Uint8List>{
        for (final entry in _vaultKeys.entries)
          entry.key: Uint8List.fromList(entry.value),
      };
      final decoded = await Isolate.run(
        () => _decryptVaultItemsInBackground(rows, keyCopies),
      );
      for (final item in decoded.items) {
        _itemsById[item.id] = item;
      }
      _corruptedItemIds.addAll(decoded.corruptedIds);
      return;
    }

    for (final row in contents.items) {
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

Future<({List<VaultItem> items, List<String> corruptedIds})>
_decryptVaultItemsInBackground(
  List<Map<String, Object?>> rows,
  Map<String, Uint8List> vaultKeys,
) async {
  final crypto = DartCryptoEngine();
  final items = <VaultItem>[];
  final corruptedIds = <String>[];
  Uint8List aad(String domain) =>
      Uint8List.fromList(utf8.encode('safecode:v2:$domain'));

  try {
    for (final row in rows) {
      final itemId = row['id'] as String;
      final vaultId = row['vault_id'] as String;
      final vaultKey = vaultKeys[vaultId];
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
          aad: aad('item_key:$vaultId:$itemId'),
        );
        final encPayload = EncryptedBox.fromEncodedString(
          row['encrypted_payload'] as String,
        );
        payloadBytes = await crypto.decrypt(
          box: encPayload,
          key: itemDek,
          aad: aad('item_payload:$vaultId:$itemId'),
        );
        final envelope =
            jsonDecode(utf8.decode(payloadBytes)) as Map<String, dynamic>;
        final type = VaultItemType.fromCode(envelope['type'] as int? ?? 0);
        final isFavorite = envelope['isFavorite'] as bool? ?? false;
        final folderId = envelope['folderId'] as String?;
        final deletedAtMs = envelope['deletedAt'] as int?;
        final payloadJson =
            envelope['payload'] as Map<String, dynamic>? ?? const {};

        items.add(
          VaultItem(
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
                : DateTime.fromMillisecondsSinceEpoch(
                    deletedAtMs,
                    isUtc: true,
                  ),
          ),
        );
      } catch (_) {
        corruptedIds.add(itemId);
      } finally {
        if (itemDek != null) crypto.zeroize(itemDek);
        if (payloadBytes != null) crypto.zeroize(payloadBytes);
      }
    }
  } finally {
    for (final key in vaultKeys.values) {
      crypto.zeroize(key);
    }
  }

  return (items: items, corruptedIds: corruptedIds);
}
