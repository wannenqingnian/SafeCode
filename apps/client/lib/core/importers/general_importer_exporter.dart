import 'dart:convert';
import 'dart:typed_data';

import 'package:uuid/uuid.dart';
import 'package:xml/xml.dart';

import '../crypto/crypto_engine.dart';
import '../crypto/crypto_models.dart';
import '../vault/vault_models.dart';
import '../vault/vault_repository.dart';
import 'safeincloud/sic_xml_csv_parser.dart';

enum GeneralImportSource {
  bitwardenJson('Bitwarden (JSON)'),
  bitwardenCsv('Bitwarden (CSV)'),
  onePasswordCsv('1Password (CSV)'),
  keepassXml('KeePass (XML)'),
  lastPassCsv('LastPass (CSV)'),
  browserCsv('Chrome / Edge / Firefox (CSV)'),
  genericJson('SafeCode / 通用 JSON'),
  genericCsv('通用 CSV');

  const GeneralImportSource(this.label);
  final String label;
}

/// 通用导入导出与本地加密备份服务 (.safecode.bak)
class GeneralImporterExporter {
  GeneralImporterExporter({
    required this.repo,
    required this.crypto,
  });

  final VaultRepository repo;
  final CryptoEngine crypto;
  static const _uuid = Uuid();

  /// 创建本地端到端加密备份 (.safecode.bak)
  Future<Uint8List> createEncryptedBackup({
    required String backupPassword,
    KdfParams? kdfParamsOverride,
    bool enforceMinKdfParams = true,
  }) async {
    if (backupPassword.length < 8) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidPassword,
        '备份加密密码不能少于 8 位',
      );
    }

    final kdf = kdfParamsOverride ??
        KdfParams(
          memoryKiB: KdfParams.minProductionMemoryKiB,
          iterations: KdfParams.minProductionIterations,
          parallelism: 1,
          salt: crypto.generateRandomBytes(32),
        );
    final material = await crypto.deriveMasterKeyMaterial(
      masterPassword: backupPassword,
      params: kdf,
      enforceMinParams: enforceMinKdfParams,
    );

    final snapshot = {
      'format': 'safecode-backup',
      'version': 2,
      'exportedAt': DateTime.now().toUtc().toIso8601String(),
      'items': repo.listAllItems().map((i) => {
            'id': i.id,
            'type': i.type.code,
            'isFavorite': i.isFavorite,
            'createdAt': i.createdAt.toUtc().toIso8601String(),
            'updatedAt': i.updatedAt.toUtc().toIso8601String(),
            'deletedAt': i.deletedAt?.toUtc().toIso8601String(),
            'payload': i.payload.toJson(),
          }).toList(),
    };

    final plainBytes = Uint8List.fromList(utf8.encode(jsonEncode(snapshot)));
    try {
      final box = await crypto.encrypt(
        plaintext: plainBytes,
        key: material.masterEncryptionKey,
        aad: Uint8List.fromList(utf8.encode('safecode:v2:encrypted_backup')),
      );
      final envelope = {
        'magic': 'SAFECODE_BAK',
        'version': 2,
        'kdf': kdf.toJson(),
        'box': box.toJson(),
      };
      return Uint8List.fromList(utf8.encode(jsonEncode(envelope)));
    } finally {
      material.zeroize();
      crypto.zeroize(plainBytes);
    }
  }

  /// 从本地加密备份 (.safecode.bak) 解密并原子恢复到指定保险库
  Future<int> restoreEncryptedBackup({
    required Uint8List backupBytes,
    required String backupPassword,
    required String targetVaultId,
    bool enforceMinKdfParams = true,
  }) async {
    final decoded = jsonDecode(utf8.decode(backupBytes));
    if (decoded is! Map<String, dynamic> || decoded['magic'] != 'SAFECODE_BAK') {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidFormat,
        '不是有效的 SafeCode 加密备份文件 (.safecode.bak)',
      );
    }

    final kdf = KdfParams.fromJson(decoded['kdf'] as Map<String, dynamic>);
    final box = EncryptedBox.fromJson(decoded['box'] as Map<String, dynamic>);
    final material = await crypto.deriveMasterKeyMaterial(
      masterPassword: backupPassword,
      params: kdf,
      enforceMinParams: enforceMinKdfParams,
    );

    Uint8List? plainBytes;
    try {
      plainBytes = await crypto.decrypt(
        box: box,
        key: material.masterEncryptionKey,
        aad: Uint8List.fromList(utf8.encode('safecode:v2:encrypted_backup')),
      );
      final snapshot =
          jsonDecode(utf8.decode(plainBytes)) as Map<String, dynamic>;
      final rawItems = (snapshot['items'] as List<dynamic>? ?? const [])
          .whereType<Map<String, dynamic>>();

      final entries = <({
        VaultItem item,
        List<({String fileName, String mimeType, Uint8List bytes})> rawAttachments,
      })>[];

      for (final raw in rawItems) {
        final now = DateTime.now().toUtc();
        final item = VaultItem(
          id: _uuid.v4(),
          vaultId: targetVaultId,
          type: VaultItemType.fromCode(raw['type'] as int? ?? 0),
          isFavorite: raw['isFavorite'] as bool? ?? false,
          createdAt: DateTime.tryParse(raw['createdAt'] as String? ?? '') ?? now,
          updatedAt: DateTime.tryParse(raw['updatedAt'] as String? ?? '') ?? now,
          deletedAt: raw['deletedAt'] == null
              ? null
              : DateTime.tryParse(raw['deletedAt'] as String),
          payload: VaultItemPayload.fromJson(
            raw['payload'] as Map<String, dynamic>? ?? const {},
          ),
        );
        entries.add((item: item, rawAttachments: const []));
      }

      return await repo.importBatchAtomically(
        vaultId: targetVaultId,
        entries: entries,
      );
    } on SafeCodeCryptoException catch (e) {
      if (e.code == CryptoErrorCode.authenticationFailed) {
        throw const SafeCodeCryptoException(
          CryptoErrorCode.invalidPassword,
          '备份密码错误或备份文件已被篡改',
        );
      }
      rethrow;
    } finally {
      material.zeroize();
      if (plainBytes != null) crypto.zeroize(plainBytes);
    }
  }

  /// 明文导出 JSON（仅在 UI 完成主密码二次认证与安全风险确认后调用）
  String exportPlaintextJson({String? vaultId}) {
    final items = repo.listItems(vaultId: vaultId);
    return const JsonEncoder.withIndent('  ').convert({
      'warning': 'PLAINTEXT EXPORT - HANDLE WITH EXTREME CARE',
      'exportedAt': DateTime.now().toUtc().toIso8601String(),
      'items': items.map((i) => {
            'type': i.type.name,
            'isFavorite': i.isFavorite,
            'payload': i.payload.toJson(),
          }).toList(),
    });
  }

  /// 明文导出 CSV（仅在 UI 完成主密码二次认证与安全风险确认后调用）
  String exportPlaintextCsv({String? vaultId}) {
    final items = repo.listItems(vaultId: vaultId);
    final sb = StringBuffer()
      ..writeln('title,username,password,url,email,totp,tags,notes');
    for (final item in items) {
      final p = item.payload;
      final fields = [
        p.title,
        p.username,
        p.password,
        p.urls.isEmpty ? '' : p.urls.first,
        p.email,
        p.totpUri,
        p.tags.join(';'),
        p.notes,
      ].map(_csvEscape).join(',');
      sb.writeln(fields);
    }
    return sb.toString();
  }

  /// 从主流密码管理器及浏览器格式解析条目
  List<VaultItem> parseGeneralImport({
    required GeneralImportSource source,
    required String content,
    required String targetVaultId,
  }) {
    return switch (source) {
      GeneralImportSource.bitwardenJson =>
        _parseBitwardenJson(content, targetVaultId),
      GeneralImportSource.keepassXml => _parseKeePassXml(content, targetVaultId),
      GeneralImportSource.genericJson =>
        _parseGenericJson(content, targetVaultId),
      GeneralImportSource.bitwardenCsv ||
      GeneralImportSource.onePasswordCsv ||
      GeneralImportSource.lastPassCsv ||
      GeneralImportSource.browserCsv ||
      GeneralImportSource.genericCsv =>
        _parseStandardCsv(content, targetVaultId),
    };
  }

  List<VaultItem> _parseBitwardenJson(String content, String vaultId) {
    final root = jsonDecode(content) as Map<String, dynamic>;
    final rawItems = (root['items'] as List<dynamic>? ?? const [])
        .whereType<Map<String, dynamic>>();
    final now = DateTime.now().toUtc();
    final out = <VaultItem>[];

    for (final raw in rawItems) {
      final name = raw['name'] as String? ?? 'Bitwarden 条目';
      final notes = raw['notes'] as String? ?? '';
      final favorite = raw['favorite'] as bool? ?? false;
      final bwType = raw['type'] as int? ?? 1;
      final login = raw['login'] as Map<String, dynamic>?;
      final uris = (login?['uris'] as List<dynamic>? ?? const [])
          .whereType<Map<String, dynamic>>()
          .map((u) => (u['uri'] as String? ?? '').trim())
          .where((u) => u.isNotEmpty)
          .toList();

      final customFields = (raw['fields'] as List<dynamic>? ?? const [])
          .whereType<Map<String, dynamic>>()
          .map((f) => CustomField(
                id: _uuid.v4(),
                label: f['name'] as String? ?? '字段',
                value: f['value'] as String? ?? '',
                isProtected: (f['type'] as int? ?? 0) == 1,
              ))
          .toList();

      final itemType = switch (bwType) {
        2 => VaultItemType.secureNote,
        3 => VaultItemType.bankCard,
        4 => VaultItemType.identity,
        _ => VaultItemType.websiteLogin,
      };

      out.add(VaultItem(
        id: _uuid.v4(),
        vaultId: vaultId,
        type: itemType,
        isFavorite: favorite,
        createdAt: now,
        updatedAt: now,
        payload: VaultItemPayload(
          title: name,
          username: login?['username'] as String? ?? '',
          password: login?['password'] as String? ?? '',
          urls: uris,
          totpUri: login?['totp'] as String? ?? '',
          notes: notes,
          customFields: customFields,
        ),
      ));
    }
    return out;
  }

  List<VaultItem> _parseKeePassXml(String content, String vaultId) {
    final upper = content.toUpperCase();
    if (upper.contains('<!DOCTYPE') || upper.contains('<!ENTITY')) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidFormat,
        '检测到危险 XML DOCTYPE/ENTITY 声明，已拦截',
      );
    }
    final doc = XmlDocument.parse(content);
    final now = DateTime.now().toUtc();
    final out = <VaultItem>[];

    for (final entry in doc.findAllElements('Entry')) {
      String title = '';
      String username = '';
      String password = '';
      String url = '';
      String notes = '';
      String totp = '';
      final extras = <String, String>{};

      for (final strEl in entry.findElements('String')) {
        final key = strEl.findElements('Key').firstOrNull?.innerText.trim() ?? '';
        final val = strEl.findElements('Value').firstOrNull?.innerText ?? '';
        if (val.isEmpty) continue;
        switch (key.toLowerCase()) {
          case 'title':
            title = val;
          case 'username':
            username = val;
          case 'password':
            password = val;
          case 'url':
            url = val;
          case 'notes':
            notes = val;
          case 'otp':
          case 'totp':
            totp = val;
          default:
            if (key.isNotEmpty) extras[key] = val;
        }
      }
      if (title.isEmpty && username.isEmpty && password.isEmpty) continue;
      out.add(VaultItem(
        id: _uuid.v4(),
        vaultId: vaultId,
        type: url.isNotEmpty ? VaultItemType.websiteLogin : VaultItemType.secureNote,
        createdAt: now,
        updatedAt: now,
        payload: VaultItemPayload(
          title: title.isEmpty ? 'KeePass 条目' : title,
          username: username,
          password: password,
          urls: url.isEmpty ? const [] : [url],
          notes: notes,
          totpUri: totp,
          extraFields: extras,
        ),
      ));
    }
    return out;
  }

  List<VaultItem> _parseGenericJson(String content, String vaultId) {
    final decoded = jsonDecode(content);
    final list = decoded is List
        ? decoded
        : (decoded is Map<String, dynamic>
            ? (decoded['items'] as List<dynamic>? ?? const [])
            : const []);
    final now = DateTime.now().toUtc();
    final out = <VaultItem>[];

    for (final raw in list.whereType<Map<String, dynamic>>()) {
      final payloadMap =
          raw['payload'] is Map<String, dynamic> ? raw['payload'] as Map<String, dynamic> : raw;
      out.add(VaultItem(
        id: _uuid.v4(),
        vaultId: vaultId,
        type: VaultItemType.websiteLogin,
        isFavorite: raw['isFavorite'] as bool? ?? false,
        createdAt: now,
        updatedAt: now,
        payload: VaultItemPayload.fromJson(payloadMap),
      ));
    }
    return out;
  }

  List<VaultItem> _parseStandardCsv(String content, String vaultId) {
    final rows = SicXmlCsvParser.parseCsvRows(content);
    if (rows.length < 2) return const [];
    final headers = rows.first.map((h) => h.trim().toLowerCase()).toList();
    final now = DateTime.now().toUtc();
    final out = <VaultItem>[];

    for (var i = 1; i < rows.length; i++) {
      final row = rows[i];
      if (row.every((c) => c.trim().isEmpty)) continue;

      String title = '';
      String username = '';
      String password = '';
      String url = '';
      String notes = '';
      String totp = '';
      final tags = <String>[];

      for (var c = 0; c < headers.length && c < row.length; c++) {
        final h = headers[c];
        final v = row[c].trim();
        if (v.isEmpty) continue;
        if (h == 'name' || h == 'title' || h == '标题') {
          title = v;
        } else if (h == 'username' || h == 'login_username' || h == 'login' || h == '用户名') {
          username = v;
        } else if (h == 'password' || h == 'login_password' || h == '密码') {
          password = v;
        } else if (h == 'url' || h == 'login_uri' || h == 'website' || h == '网址') {
          url = v;
        } else if (h == 'note' || h == 'notes' || h == 'extra' || h == '备注') {
          notes = v;
        } else if (h == 'totp' || h == 'login_totp' || h == 'otp') {
          totp = v;
        } else if (h == 'grouping' || h == 'folder' || h == 'tags' || h == '标签') {
          tags.addAll(v.split(RegExp(r'[,;]')).map((e) => e.trim()).where((e) => e.isNotEmpty));
        }
      }

      if (title.isEmpty) {
        title = url.isNotEmpty ? (Uri.tryParse(url)?.host ?? url) : 'CSV 条目 #$i';
      }
      out.add(VaultItem(
        id: _uuid.v4(),
        vaultId: vaultId,
        type: VaultItemType.websiteLogin,
        createdAt: now,
        updatedAt: now,
        payload: VaultItemPayload(
          title: title,
          username: username,
          password: password,
          urls: url.isEmpty ? const [] : [url],
          notes: notes,
          totpUri: totp,
          tags: tags,
        ),
      ));
    }
    return out;
  }

  static String _csvEscape(String value) {
    if (value.contains(',') || value.contains('"') || value.contains('\n')) {
      return '"${value.replaceAll('"', '""')}"';
    }
    return value;
  }
}
