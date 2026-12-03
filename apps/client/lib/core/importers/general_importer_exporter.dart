import 'dart:convert';
import 'dart:typed_data';

import 'package:uuid/uuid.dart';
import 'package:xml/xml.dart';

import '../crypto/crypto_engine.dart';
import '../crypto/crypto_models.dart';
import '../crypto/rust_argon2_ffi.dart';
import '../vault/vault_models.dart';
import '../vault/vault_repository.dart';
import 'safeincloud/sic_xml_csv_parser.dart';

enum GeneralImportSource {
  bitwardenJson('Bitwarden (JSON)', 'json', 'bitwarden'),
  bitwardenCsv('Bitwarden (CSV)', 'csv', 'bitwarden'),
  onePasswordCsv('1Password (CSV)', 'csv', '1password'),
  keepassXml('KeePass (XML)', 'xml', 'keepass'),
  lastPassCsv('LastPass (CSV)', 'csv', 'lastpass'),
  browserCsv('Chrome / Edge / Firefox (CSV)', 'csv', 'browser'),
  safeInCloudXml('SafeInCloud (XML)', 'xml', 'safeincloud'),
  genericJson('SafeCode / 通用 JSON', 'json', 'safecode'),
  genericCsv('通用 CSV', 'csv', 'safecode');

  const GeneralImportSource(this.label, this.fileExtension, this.exportSlug);
  final String label;
  final String fileExtension;
  final String exportSlug;
}

/// 通用导入导出与本地加密备份服务 (.safecode.bak)
class GeneralImporterExporter {
  static const maxEncryptedBackupBytes =
      VaultRepository.maxEncryptedBackupBytes;
  GeneralImporterExporter({required this.repo, required this.crypto});

  final VaultRepository repo;
  final CryptoEngine crypto;
  static const _uuid = Uuid();
  static bool get _useRust =>
      safecodeRustEnabled &&
      RustArgon2Ffi.isAvailable;

  /// 创建本地端到端加密备份 (.safecode.bak)。
  /// 当 [appData] 非空时，将云同步配置与软件设置一并纳入同一个加密快照中。
  Future<Uint8List> createEncryptedBackup({
    required String backupPassword,
    Map<String, dynamic>? appData,
    KdfParams? kdfParamsOverride,
    bool enforceMinKdfParams = true,
  }) async {
    if (backupPassword.length < 8) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidPassword,
        '备份加密密码不能少于 8 位',
      );
    }

    Uint8List? plainBytes;
    MasterKeyMaterial? material;
    try {
      final snapshot = Map<String, dynamic>.of(
        await repo.exportBackupSnapshot(),
      );
      if (appData != null && appData.isNotEmpty) {
        snapshot['appData'] = appData;
      }
      plainBytes = Uint8List.fromList(utf8.encode(jsonEncode(snapshot)));
      final native = crypto is DartCryptoEngine
          ? (crypto as DartCryptoEngine).nativeCore
          : null;
      if (native != null) {
        final kdf = kdfParamsOverride;
        return native.sealEncryptedBackup(
          snapshot: plainBytes,
          password: backupPassword,
          memoryKiB: kdf?.memoryKiB ?? KdfParams.minProductionMemoryKiB,
          iterations: kdf?.iterations ?? KdfParams.minProductionIterations,
          parallelism: kdf?.parallelism ?? 1,
          salt: kdf?.salt,
          enforceMinimum: enforceMinKdfParams,
        );
      }

      final kdf =
          kdfParamsOverride ??
          KdfParams(
            memoryKiB: KdfParams.minProductionMemoryKiB,
            iterations: KdfParams.minProductionIterations,
            parallelism: 1,
            salt: crypto.generateRandomBytes(32),
          );
      material = await crypto.deriveMasterKeyMaterial(
        masterPassword: backupPassword,
        params: kdf,
        enforceMinParams: enforceMinKdfParams,
      );
      final box = await crypto.encrypt(
        plaintext: plainBytes,
        key: material.masterEncryptionKey,
        aad: Uint8List.fromList(utf8.encode('safecode:v2:encrypted_backup')),
      );
      final envelope = {
        'magic': 'SAFECODE_BAK',
        'version': 3,
        'kdf': kdf.toJson(),
        'box': box.toJson(),
      };
      final encoded = utf8.encode(jsonEncode(envelope));
      if (encoded.length > maxEncryptedBackupBytes) {
        throw const FormatException('备份文件超过 256 MB');
      }
      return encoded;
    } finally {
      material?.zeroize();
      if (plainBytes != null) crypto.zeroize(plainBytes);
    }
  }

  /// 原子恢复新备份中的保险库，或向指定保险库导入旧备份的条目。
  /// 若备份中包含软件数据（云同步配置与设置）且提供了 [onRestoreAppData]，在保险库恢复成功后回调应用。
  Future<int> restoreEncryptedBackup({
    required Uint8List backupBytes,
    required String backupPassword,
    required String targetVaultId,
    Future<void> Function(Map<String, dynamic> appData)? onRestoreAppData,
    bool enforceMinKdfParams = true,
  }) async {
    if (backupBytes.length > maxEncryptedBackupBytes) {
      throw const FormatException('备份文件超过 256 MB');
    }
    final decoded = jsonDecode(utf8.decode(backupBytes));
    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('不是有效的 SafeCode 加密备份文件');
    }
    final magic = decoded['magic'];
    final legacyAuto = magic == 'SAFECODE_AUTOBACKUP_V1';
    if (magic != 'SAFECODE_BAK' &&
        !legacyAuto &&
        magic != 'SAFECODE_AUTOBACKUP_V2') {
      throw const FormatException('不是有效的 SafeCode 加密备份文件');
    }

    Uint8List? plainBytes;
    MasterKeyMaterial? material;
    try {
      final Map<String, dynamic> snapshot;
      if (magic == 'SAFECODE_BAK') {
        final native = crypto is DartCryptoEngine
            ? (crypto as DartCryptoEngine).nativeCore
            : null;
        if (native != null) {
          plainBytes = native.openEncryptedBackup(
            envelope: backupBytes,
            password: backupPassword,
            enforceMinimum: enforceMinKdfParams,
          );
        } else {
          material = await crypto.deriveMasterKeyMaterial(
            masterPassword: backupPassword,
            params: KdfParams.fromJson(decoded['kdf'] as Map<String, dynamic>),
            enforceMinParams: enforceMinKdfParams,
          );
          plainBytes = await crypto.decrypt(
            box: EncryptedBox.fromJson(decoded['box'] as Map<String, dynamic>),
            key: material.masterEncryptionKey,
            aad: Uint8List.fromList(
              utf8.encode('safecode:v2:encrypted_backup'),
            ),
          );
        }
        snapshot = jsonDecode(utf8.decode(plainBytes)) as Map<String, dynamic>;
      } else {
        snapshot = await repo.decryptAutoBackup(
          decoded,
          backupPassword,
          enforceMinKdfParams: enforceMinKdfParams,
        );
      }
      if (!legacyAuto && snapshot['version'] == 3) {
        final restoredCount = await repo.restoreBackupSnapshot(snapshot);
        final appData = snapshot['appData'];
        if (appData is Map<String, dynamic> && onRestoreAppData != null) {
          await onRestoreAppData(appData);
        }
        return restoredCount;
      }
      if (snapshot['version'] != (legacyAuto ? 1 : 2)) {
        throw const FormatException('不支持此备份版本');
      }
      final rawItems = (snapshot['items'] as List<dynamic>? ?? const [])
          .whereType<Map<String, dynamic>>();

      final entries = <VaultImportEntry>[];

      for (final raw in rawItems) {
        final now = DateTime.now().toUtc();
        final item = VaultItem(
          id: _uuid.v4(),
          vaultId: targetVaultId,
          type: legacyAuto
              ? VaultItemType.values.byName(raw['type'] as String)
              : VaultItemType.fromCode(raw['type'] as int? ?? 0),
          isFavorite: raw['isFavorite'] as bool? ?? false,
          createdAt:
              DateTime.tryParse(raw['createdAt'] as String? ?? '') ?? now,
          updatedAt:
              DateTime.tryParse(raw['updatedAt'] as String? ?? '') ?? now,
          deletedAt: raw['deletedAt'] == null
              ? null
              : DateTime.tryParse(raw['deletedAt'] as String),
          payload: VaultItemPayload.fromJson(
            raw['payload'] as Map<String, dynamic>? ?? const {},
          ).copyWith(attachments: const []),
        );
        entries.add((item: item, rawAttachments: const []));
      }

      return await repo.importBatchAtomically(
        vaultId: targetVaultId,
        entries: entries,
      );
    } on SafeCodeCryptoException catch (e) {
      if (e.code == CryptoErrorCode.authenticationFailed) {
        throw SafeCodeCryptoException(
          CryptoErrorCode.invalidPassword,
          legacyAuto ? '旧自动备份只可在原保险库中恢复' : '备份密码错误或备份文件已被篡改',
        );
      }
      rethrow;
    } finally {
      material?.zeroize();
      if (plainBytes != null) crypto.zeroize(plainBytes);
    }
  }

  /// 按指定格式明文导出（与导入格式 1:1 保持一致，需在 UI 完成主密码二次认证与风险确认后调用）
  String exportByFormat({
    required GeneralImportSource format,
    String? vaultId,
  }) {
    if (_useRust) {
      final native = RustVaultCrypto.open();
      final items = repo.listItems(vaultId: vaultId);
      final request = Uint8List.fromList(
        utf8.encode(
          jsonEncode({
            'exportedAt': DateTime.now().toUtc().toIso8601String(),
            'items': [
              for (final item in items)
                {
                  'id': item.id,
                  'type': item.type.name,
                  'isFavorite': item.isFavorite,
                  'updatedAt': item.updatedAt
                      .toUtc()
                      .millisecondsSinceEpoch
                      .toString(),
                  'payload': item.payload.toJson(),
                },
            ],
          }),
        ),
      );
      try {
        final result = native.generalImport(
          source: format.index,
          input: request,
          export: true,
        );
        if (result.status != 0 || result.bytes == null) {
          throw const FormatException('Rust 明文导出失败');
        }
        final output = Uint8List.fromList(result.bytes!);
        try {
          return utf8.decode(output);
        } finally {
          output.fillRange(0, output.length, 0);
        }
      } finally {
        request.fillRange(0, request.length, 0);
      }
    }
    return switch (format) {
      GeneralImportSource.bitwardenJson => _exportBitwardenJson(
        vaultId: vaultId,
      ),
      GeneralImportSource.bitwardenCsv => _exportBitwardenCsv(vaultId: vaultId),
      GeneralImportSource.onePasswordCsv => _exportOnePasswordCsv(
        vaultId: vaultId,
      ),
      GeneralImportSource.keepassXml => _exportKeePassXml(vaultId: vaultId),
      GeneralImportSource.lastPassCsv => _exportLastPassCsv(vaultId: vaultId),
      GeneralImportSource.browserCsv => _exportBrowserCsv(vaultId: vaultId),
      GeneralImportSource.safeInCloudXml => _exportSafeInCloudXml(
        vaultId: vaultId,
      ),
      GeneralImportSource.genericJson => exportPlaintextJson(vaultId: vaultId),
      GeneralImportSource.genericCsv => exportPlaintextCsv(vaultId: vaultId),
    };
  }

  /// 明文导出 JSON（仅在 UI 完成主密码二次认证与安全风险确认后调用）
  String exportPlaintextJson({String? vaultId}) {
    final items = repo.listItems(vaultId: vaultId);
    return const JsonEncoder.withIndent('  ').convert({
      'warning': 'PLAINTEXT EXPORT - HANDLE WITH EXTREME CARE',
      'exportedAt': DateTime.now().toUtc().toIso8601String(),
      'items': items
          .map(
            (i) => {
              'type': i.type.name,
              'isFavorite': i.isFavorite,
              'payload': i.payload.toJson(),
            },
          )
          .toList(),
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

  String _exportBitwardenJson({String? vaultId}) {
    final items = repo.listItems(vaultId: vaultId);
    return const JsonEncoder.withIndent('  ').convert({
      'encrypted': false,
      'folders': const <Object>[],
      'items': items.map((item) {
        final p = item.payload;
        final bwType = switch (item.type) {
          VaultItemType.secureNote => 2,
          VaultItemType.bankCard => 3,
          VaultItemType.identity => 4,
          _ => 1,
        };
        final fields = <Map<String, dynamic>>[
          for (final cf in p.customFields)
            {
              'name': cf.label,
              'value': cf.value,
              'type': cf.isProtected ? 1 : 0,
            },
          for (final entry in p.extraFields.entries)
            {'name': entry.key, 'value': entry.value, 'type': 0},
        ];
        return {
          'id': item.id,
          'type': bwType,
          'name': p.title,
          'notes': p.notes.isEmpty ? null : p.notes,
          'favorite': item.isFavorite,
          'fields': fields,
          if (bwType == 1)
            'login': {
              'uris': [
                for (final u in p.urls) {'match': null, 'uri': u},
              ],
              'username': p.username.isEmpty ? null : p.username,
              'password': p.password.isEmpty ? null : p.password,
              'totp': p.totpUri.isEmpty ? null : p.totpUri,
            },
        };
      }).toList(),
    });
  }

  String _exportBitwardenCsv({String? vaultId}) {
    final items = repo.listItems(vaultId: vaultId);
    final sb = StringBuffer()
      ..writeln(
        'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp',
      );
    for (final item in items) {
      final p = item.payload;
      final bwType = item.type == VaultItemType.secureNote ? 'note' : 'login';
      final fieldsStr = p.customFields
          .map((cf) => '${cf.label}: ${cf.value}')
          .join('\n');
      sb.writeln(
        [
          p.tags.isEmpty ? '' : p.tags.first,
          item.isFavorite ? '1' : '',
          bwType,
          p.title,
          p.notes,
          fieldsStr,
          '0',
          p.urls.isEmpty ? '' : p.urls.first,
          p.username,
          p.password,
          p.totpUri,
        ].map(_csvEscape).join(','),
      );
    }
    return sb.toString();
  }

  String _exportOnePasswordCsv({String? vaultId}) {
    final items = repo.listItems(vaultId: vaultId);
    final sb = StringBuffer()
      ..writeln('Title,Url,Username,Password,OTPAuth,Favorite,Tags,Notes');
    for (final item in items) {
      final p = item.payload;
      sb.writeln(
        [
          p.title,
          p.urls.isEmpty ? '' : p.urls.first,
          p.username,
          p.password,
          p.totpUri,
          item.isFavorite ? 'true' : 'false',
          p.tags.join(';'),
          p.notes,
        ].map(_csvEscape).join(','),
      );
    }
    return sb.toString();
  }

  String _exportLastPassCsv({String? vaultId}) {
    final items = repo.listItems(vaultId: vaultId);
    final sb = StringBuffer()
      ..writeln('url,username,password,totp,extra,name,grouping,fav');
    for (final item in items) {
      final p = item.payload;
      sb.writeln(
        [
          p.urls.isEmpty ? '' : p.urls.first,
          p.username,
          p.password,
          p.totpUri,
          p.notes,
          p.title,
          p.tags.join(';'),
          item.isFavorite ? '1' : '0',
        ].map(_csvEscape).join(','),
      );
    }
    return sb.toString();
  }

  String _exportBrowserCsv({String? vaultId}) {
    final items = repo.listItems(vaultId: vaultId);
    final sb = StringBuffer()..writeln('name,url,username,password,note');
    for (final item in items) {
      final p = item.payload;
      sb.writeln(
        [
          p.title,
          p.urls.isEmpty ? '' : p.urls.first,
          p.username,
          p.password,
          p.notes,
        ].map(_csvEscape).join(','),
      );
    }
    return sb.toString();
  }

  String _exportKeePassXml({String? vaultId}) {
    final items = repo.listItems(vaultId: vaultId);
    final builder = XmlBuilder();
    builder.processing('xml', 'version="1.0" encoding="utf-8"');
    builder.element(
      'KeePassFile',
      nest: () {
        builder.element(
          'Root',
          nest: () {
            builder.element(
              'Group',
              nest: () {
                builder.element('Name', nest: 'SafeCode');
                for (final item in items) {
                  final p = item.payload;
                  builder.element(
                    'Entry',
                    nest: () {
                      void addStr(
                        String key,
                        String value, {
                        bool protect = false,
                      }) {
                        if (value.isEmpty) return;
                        builder.element(
                          'String',
                          nest: () {
                            builder.element('Key', nest: key);
                            builder.element(
                              'Value',
                              attributes: protect
                                  ? {'ProtectInMemory': 'True'}
                                  : const {},
                              nest: value,
                            );
                          },
                        );
                      }

                      addStr('Title', p.title);
                      addStr('UserName', p.username);
                      addStr('Password', p.password, protect: true);
                      if (p.urls.isNotEmpty) addStr('URL', p.urls.first);
                      addStr('Notes', p.notes);
                      addStr('otp', p.totpUri, protect: true);
                      if (p.email.isNotEmpty) addStr('Email', p.email);
                      for (final cf in p.customFields) {
                        addStr(cf.label, cf.value, protect: cf.isProtected);
                      }
                      for (final entry in p.extraFields.entries) {
                        addStr(entry.key, entry.value);
                      }
                    },
                  );
                }
              },
            );
          },
        );
      },
    );
    return builder.buildDocument().toXmlString(pretty: true);
  }

  String _exportSafeInCloudXml({String? vaultId}) {
    final items = repo.listItems(vaultId: vaultId);
    final labelIds = <String, String>{};
    var nextLabelId = 1;
    for (final item in items) {
      for (final tag in item.payload.tags) {
        if (tag.isNotEmpty && !labelIds.containsKey(tag)) {
          labelIds[tag] = '${nextLabelId++}';
        }
      }
    }

    final builder = XmlBuilder();
    builder.processing('xml', 'version="1.0" encoding="utf-8"');
    builder.element(
      'database',
      nest: () {
        for (final entry in labelIds.entries) {
          builder.element(
            'label',
            attributes: {'id': entry.value, 'name': entry.key},
          );
        }
        for (final item in items) {
          final p = item.payload;
          final attrs = <String, String>{
            'title': p.title,
            'uuid': item.id,
            'time_stamp': item.updatedAt.millisecondsSinceEpoch.toString(),
            if (item.isFavorite) 'star': 'true',
          };
          builder.element(
            'card',
            attributes: attrs,
            nest: () {
              void addField(String name, String type, String value) {
                if (value.isEmpty) return;
                builder.element(
                  'field',
                  attributes: {'name': name, 'type': type},
                  nest: value,
                );
              }

              addField('Login', 'login', p.username);
              addField('Password', 'password', p.password);
              for (final u in p.urls) {
                addField('Website', 'website', u);
              }
              addField('Email', 'email', p.email);
              addField('Phone', 'phone', p.phone);
              addField('One-time password', 'one_time_password', p.totpUri);
              for (final cf in p.customFields) {
                addField(
                  cf.label,
                  cf.isProtected ? 'secret' : 'text',
                  cf.value,
                );
              }
              for (final entry in p.extraFields.entries) {
                addField(entry.key, 'text', entry.value);
              }
              if (p.notes.isNotEmpty) {
                builder.element('notes', nest: p.notes);
              }
              for (final tag in p.tags) {
                final lid = labelIds[tag];
                if (lid != null) {
                  builder.element('label_id', nest: lid);
                }
              }
            },
          );
        }
      },
    );
    return builder.buildDocument().toXmlString(pretty: true);
  }

  /// 从主流密码管理器及浏览器格式解析条目
  List<VaultItem> parseGeneralImport({
    required GeneralImportSource source,
    required String content,
    required String targetVaultId,
  }) {
    if (_useRust) {
      final native = RustVaultCrypto.open();
      final input = Uint8List.fromList(utf8.encode(content));
      try {
        final result = native.generalImport(
          source: source.index,
          input: input,
          export: false,
        );
        if (result.status != 0 || result.bytes == null) {
          final message = switch (result.status) {
            1 => '导入格式不受支持',
            3 => '检测到危险 XML DOCTYPE/ENTITY 声明，已拦截',
            4 => '导入文件超过解析大小或结构限制',
            _ => '导入文件格式无效',
          };
          throw FormatException(message);
        }
        final parsed = jsonDecode(utf8.decode(result.bytes!)) as List<dynamic>;
        final now = DateTime.now().toUtc();
        return [
          for (final raw in parsed.whereType<Map<String, dynamic>>())
            VaultItem(
              id: _uuid.v4(),
              vaultId: targetVaultId,
              type: VaultItemType.values.firstWhere(
                (type) => type.name == raw['type'],
                orElse: () => VaultItemType.websiteLogin,
              ),
              isFavorite: raw['isFavorite'] as bool? ?? false,
              createdAt: _portableDate(raw['createdAt']) ?? now,
              updatedAt: _portableDate(raw['updatedAt']) ?? now,
              deletedAt: _portableDate(raw['deletedAt']),
              payload: VaultItemPayload.fromJson(
                _normalizePortablePayload(
                  raw['payload'] as Map<String, dynamic>? ?? const {},
                ),
              ),
            ),
        ];
      } finally {
        input.fillRange(0, input.length, 0);
      }
    }
    return switch (source) {
      GeneralImportSource.bitwardenJson => _parseBitwardenJson(
        content,
        targetVaultId,
      ),
      GeneralImportSource.keepassXml => _parseKeePassXml(
        content,
        targetVaultId,
      ),
      GeneralImportSource.safeInCloudXml => _parseSafeInCloudXml(
        content,
        targetVaultId,
      ),
      GeneralImportSource.genericJson => _parseGenericJson(
        content,
        targetVaultId,
      ),
      GeneralImportSource.bitwardenCsv ||
      GeneralImportSource.onePasswordCsv ||
      GeneralImportSource.lastPassCsv ||
      GeneralImportSource.browserCsv ||
      GeneralImportSource.genericCsv => _parseStandardCsv(
        content,
        targetVaultId,
      ),
    };
  }

  static DateTime? _portableDate(Object? raw) {
    if (raw is int) {
      return DateTime.fromMillisecondsSinceEpoch(raw, isUtc: true);
    }
    if (raw is! String || raw.trim().isEmpty) return null;
    final numeric = int.tryParse(raw);
    if (numeric != null) {
      return DateTime.fromMillisecondsSinceEpoch(numeric, isUtc: true);
    }
    return DateTime.tryParse(raw)?.toUtc();
  }

  static Map<String, dynamic> _normalizePortablePayload(
    Map<String, dynamic> raw,
  ) {
    final customFields = (raw['customFields'] as List<dynamic>? ?? const [])
        .whereType<Map<String, dynamic>>()
        .map((field) {
          final id = field['id'] as String?;
          return {...field, 'id': id == null || id.isEmpty ? _uuid.v4() : id};
        })
        .toList();
    final rawExtra = raw['extraFields'];
    final extraFields = rawExtra is List
        ? {
            for (final pair in rawExtra.whereType<List<dynamic>>())
              if (pair.length >= 2) pair[0].toString(): pair[1].toString(),
          }
        : rawExtra;
    final passwordHistory =
        (raw['passwordHistory'] as List<dynamic>? ?? const [])
            .whereType<Map<String, dynamic>>()
            .map((history) {
              final changedAt = history['changedAt'] ?? history['date'];
              return {
                ...history,
                'changedAt':
                    _portableDate(changedAt)?.toIso8601String() ??
                    DateTime.fromMillisecondsSinceEpoch(
                      0,
                      isUtc: true,
                    ).toIso8601String(),
              };
            })
            .toList();
    return {
      ...raw,
      'customFields': customFields,
      'extraFields': extraFields,
      'passwordHistory': passwordHistory,
    };
  }

  List<VaultItem> _parseSafeInCloudXml(String content, String vaultId) {
    final parsed = SicXmlCsvParser.parseXml(content);
    return parsed.cards
        .where((c) => !c.isTemplate)
        .map(
          (c) => VaultItem(
            id: _uuid.v4(),
            vaultId: vaultId,
            type: c.itemType,
            isFavorite: c.isFavorite,
            createdAt: c.createdAt,
            updatedAt: c.updatedAt,
            deletedAt: c.isDeleted ? c.updatedAt : null,
            payload: c.payload,
          ),
        )
        .toList();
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
          .map(
            (f) => CustomField(
              id: _uuid.v4(),
              label: f['name'] as String? ?? '字段',
              value: f['value'] as String? ?? '',
              isProtected: (f['type'] as int? ?? 0) == 1,
            ),
          )
          .toList();

      final itemType = switch (bwType) {
        2 => VaultItemType.secureNote,
        3 => VaultItemType.bankCard,
        4 => VaultItemType.identity,
        _ => VaultItemType.websiteLogin,
      };

      out.add(
        VaultItem(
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
        ),
      );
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
        final key =
            strEl.findElements('Key').firstOrNull?.innerText.trim() ?? '';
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
      out.add(
        VaultItem(
          id: _uuid.v4(),
          vaultId: vaultId,
          type: url.isNotEmpty
              ? VaultItemType.websiteLogin
              : VaultItemType.secureNote,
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
        ),
      );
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
      final payloadMap = raw['payload'] is Map<String, dynamic>
          ? raw['payload'] as Map<String, dynamic>
          : raw;
      final rawTypeName = raw['type'] as String?;
      final parsedType = VaultItemType.values.firstWhere(
        (t) => t.name == rawTypeName,
        orElse: () => VaultItemType.websiteLogin,
      );
      out.add(
        VaultItem(
          id: _uuid.v4(),
          vaultId: vaultId,
          type: parsedType,
          isFavorite: raw['isFavorite'] as bool? ?? false,
          createdAt: now,
          updatedAt: now,
          payload: VaultItemPayload.fromJson(payloadMap),
        ),
      );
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
      String email = '';
      String notes = '';
      String totp = '';
      bool isFavorite = false;
      final tags = <String>[];

      for (var c = 0; c < headers.length && c < row.length; c++) {
        final h = headers[c];
        final v = row[c].trim();
        if (v.isEmpty) continue;
        if (h == 'name' || h == 'title' || h == '标题') {
          title = v;
        } else if (h == 'username' ||
            h == 'login_username' ||
            h == 'login' ||
            h == '用户名') {
          username = v;
        } else if (h == 'password' || h == 'login_password' || h == '密码') {
          password = v;
        } else if (h == 'url' ||
            h == 'login_uri' ||
            h == 'website' ||
            h == '网址') {
          url = v;
        } else if (h == 'email' || h == 'e-mail' || h == '邮箱') {
          email = v;
        } else if (h == 'note' || h == 'notes' || h == 'extra' || h == '备注') {
          notes = v;
        } else if (h == 'totp' ||
            h == 'login_totp' ||
            h == 'otp' ||
            h == 'otpauth') {
          totp = v;
        } else if (h == 'favorite' || h == 'fav' || h == '收藏') {
          isFavorite = v == '1' || v.toLowerCase() == 'true';
        } else if (h == 'grouping' ||
            h == 'folder' ||
            h == 'tags' ||
            h == '标签') {
          tags.addAll(
            v
                .split(RegExp(r'[,;]'))
                .map((e) => e.trim())
                .where((e) => e.isNotEmpty),
          );
        }
      }

      if (title.isEmpty) {
        title = url.isNotEmpty
            ? (Uri.tryParse(url)?.host ?? url)
            : 'CSV 条目 #$i';
      }
      out.add(
        VaultItem(
          id: _uuid.v4(),
          vaultId: vaultId,
          type: VaultItemType.websiteLogin,
          isFavorite: isFavorite,
          createdAt: now,
          updatedAt: now,
          payload: VaultItemPayload(
            title: title,
            username: username,
            password: password,
            email: email,
            urls: url.isEmpty ? const [] : [url],
            notes: notes,
            totpUri: totp,
            tags: tags,
          ),
        ),
      );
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
