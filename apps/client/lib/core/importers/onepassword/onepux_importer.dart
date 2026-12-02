import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:path/path.dart' as p;
import 'package:uuid/uuid.dart';

import '../../crypto/rust_argon2_ffi.dart';
import '../../vault/vault_models.dart';
import '../../vault/vault_repository.dart';

class OnePuxAttachment {
  const OnePuxAttachment({
    required this.fileName,
    required this.mimeType,
    required this.bytes,
  });

  final String fileName;
  final String mimeType;
  final Uint8List bytes;
}

class OnePuxParsedItem {
  const OnePuxParsedItem({
    required this.sourceUuid,
    required this.vaultName,
    required this.itemType,
    required this.payload,
    required this.isFavorite,
    required this.createdAt,
    required this.updatedAt,
    this.attachments = const [],
  });

  final String sourceUuid;
  final String vaultName;
  final VaultItemType itemType;
  final VaultItemPayload payload;
  final bool isFavorite;
  final DateTime createdAt;
  final DateTime updatedAt;
  final List<OnePuxAttachment> attachments;
}

class OnePuxParsedArchive {
  const OnePuxParsedArchive({required this.vaultNames, required this.items});

  final List<String> vaultNames;
  final List<OnePuxParsedItem> items;

  int get totalAttachments =>
      items.fold<int>(0, (sum, item) => sum + item.attachments.length);
}

class OnePuxImportReport {
  const OnePuxImportReport({
    required this.vaultsCreated,
    required this.itemsImported,
    required this.itemsSkipped,
    required this.attachmentsImported,
  });

  final int vaultsCreated;
  final int itemsImported;
  final int itemsSkipped;
  final int attachmentsImported;
}

/// 1Password 原生 `.1pux`（ZIP + `export.data` + `files/` 附件）无损迁移解析器与导入器。
class OnePuxImporter {
  OnePuxImporter(this._repo);

  final VaultRepository _repo;
  static const _uuid = Uuid();
  static final _rust = const bool.fromEnvironment('SAFECODE_RUST_BETA')
      ? RustVaultCrypto.open()
      : null;

  static const int maxArchiveBytes = 128 * 1024 * 1024;
  static const int maxAttachmentBytes = 25 * 1024 * 1024;

  static OnePuxParsedArchive parseBytes(Uint8List zipBytes) {
    final rust = _rust;
    if (rust != null) {
      return _parseRustArchive(rust.parseOnePuxArchive(zipBytes));
    }
    if (zipBytes.length > maxArchiveBytes) {
      throw const FormatException('.1pux 文件超过 128 MB 大小限制');
    }
    final archive = ZipDecoder().decodeBytes(zipBytes);

    ArchiveFile? exportDataFile;
    final fileMap = <String, Uint8List>{};
    var totalDecompressed = 0;

    for (final entry in archive) {
      if (!entry.isFile) continue;
      final normalized = entry.name.replaceAll('\\', '/');
      if (normalized.contains('..') || normalized.startsWith('/')) {
        throw FormatException('检测到非法归档路径: ${entry.name}');
      }
      final data = Uint8List.fromList(entry.content);
      totalDecompressed += data.length;
      if (totalDecompressed > maxArchiveBytes) {
        throw const FormatException('.1pux 解压后体积超过安全上限');
      }
      if (normalized == 'export.data' || normalized.endsWith('/export.data')) {
        exportDataFile = entry;
      } else if (normalized.startsWith('files/')) {
        final base = p.basename(normalized);
        if (base.isNotEmpty && data.length <= maxAttachmentBytes) {
          fileMap[base] = data;
          final sepIdx = base.indexOf('__');
          if (sepIdx > 0) {
            fileMap[base.substring(0, sepIdx)] = data;
          }
        }
      }
    }

    if (exportDataFile == null) {
      throw const FormatException('无效的 .1pux 文件：缺少 export.data');
    }

    final exportBytes = Uint8List.fromList(exportDataFile.content);
    final root = jsonDecode(utf8.decode(exportBytes));
    if (root is! Map<String, dynamic>) {
      throw const FormatException('export.data 格式无效');
    }

    final vaultNames = <String>[];
    final items = <OnePuxParsedItem>[];

    final accounts = (root['accounts'] as List<dynamic>? ?? const [])
        .whereType<Map<String, dynamic>>();
    for (final account in accounts) {
      final vaults = (account['vaults'] as List<dynamic>? ?? const [])
          .whereType<Map<String, dynamic>>();
      for (final vault in vaults) {
        final attrs = vault['attrs'] as Map<String, dynamic>? ?? const {};
        final vaultName = (attrs['name'] as String? ?? '1Password').trim();
        if (vaultName.isNotEmpty && !vaultNames.contains(vaultName)) {
          vaultNames.add(vaultName);
        }
        final rawItems = (vault['items'] as List<dynamic>? ?? const [])
            .whereType<Map<String, dynamic>>();
        for (final rawItem in rawItems) {
          final state = (rawItem['state'] as String? ?? 'active').toLowerCase();
          if (state == 'archived' || state == 'trashed') continue;
          final parsed = _parseItem(
            rawItem,
            vaultName: vaultName.isNotEmpty ? vaultName : '1Password',
            fileMap: fileMap,
          );
          if (parsed != null) items.add(parsed);
        }
      }
    }

    return OnePuxParsedArchive(vaultNames: vaultNames, items: items);
  }

  static OnePuxParsedArchive _parseRustArchive(Map<String, dynamic> data) {
    final vaultNames = (data['vaultNames'] as List<dynamic>? ?? const [])
        .whereType<String>()
        .toList();
    final items = <OnePuxParsedItem>[];
    for (final raw
        in (data['items'] as List<dynamic>? ?? const [])
            .whereType<Map<String, dynamic>>()) {
      final payloadData =
          raw['payload'] as Map<String, dynamic>? ?? const <String, dynamic>{};
      final rawSourceUuid = (raw['sourceUuid'] as String? ?? '').trim();
      final sourceUuid = rawSourceUuid.isEmpty ? _uuid.v4() : rawSourceUuid;
      final createdAt =
          _rustDate(raw['createdAtSeconds']) ?? DateTime.now().toUtc();
      final updatedAt = _rustDate(raw['updatedAtSeconds']) ?? createdAt;
      final importSourceId = (payloadData['importSourceId'] as String? ?? '')
          .trim();
      final customFields = <CustomField>[];
      for (final field
          in (payloadData['customFields'] as List<dynamic>? ?? const [])
              .whereType<Map<String, dynamic>>()) {
        customFields.add(
          CustomField(
            id: _uuid.v4(),
            label: field['label'] as String? ?? '',
            value: field['value'] as String? ?? '',
            isProtected: field['isProtected'] as bool? ?? false,
            fieldType: field['fieldType'] as String? ?? 'text',
          ),
        );
      }
      final history = <PasswordHistoryEntry>[];
      for (final entry
          in (payloadData['passwordHistory'] as List<dynamic>? ?? const [])
              .whereType<Map<String, dynamic>>()) {
        history.add(
          PasswordHistoryEntry(
            password: entry['password'] as String? ?? '',
            changedAt: _rustDate(entry['changedAtSeconds']) ?? updatedAt,
          ),
        );
      }
      final attachments = <OnePuxAttachment>[];
      for (final attachment
          in (raw['attachments'] as List<dynamic>? ?? const [])
              .whereType<Map<String, dynamic>>()) {
        final encoded = attachment['bytes'] as String? ?? '';
        if (encoded.isEmpty) continue;
        attachments.add(
          OnePuxAttachment(
            fileName: attachment['fileName'] as String? ?? 'attachment.bin',
            mimeType:
                attachment['mimeType'] as String? ?? 'application/octet-stream',
            bytes: Uint8List.fromList(base64Decode(encoded)),
          ),
        );
      }
      items.add(
        OnePuxParsedItem(
          sourceUuid: sourceUuid,
          vaultName: raw['vaultName'] as String? ?? '1Password',
          itemType: VaultItemType.fromCode(
            (raw['itemType'] as num? ?? 0).toInt(),
          ),
          isFavorite: raw['isFavorite'] as bool? ?? false,
          createdAt: createdAt,
          updatedAt: updatedAt,
          attachments: attachments,
          payload: VaultItemPayload(
            title: payloadData['title'] as String? ?? '1Password 条目',
            username: payloadData['username'] as String? ?? '',
            password: payloadData['password'] as String? ?? '',
            urls: (payloadData['urls'] as List<dynamic>? ?? const [])
                .whereType<String>()
                .toList(),
            email: payloadData['email'] as String? ?? '',
            phone: payloadData['phone'] as String? ?? '',
            notes: payloadData['notes'] as String? ?? '',
            totpUri: payloadData['totpUri'] as String? ?? '',
            tags: (payloadData['tags'] as List<dynamic>? ?? const [])
                .whereType<String>()
                .toList(),
            customFields: customFields,
            passwordHistory: history,
            extraFields:
                (payloadData['extraFields'] as Map<String, dynamic>? ??
                        const <String, dynamic>{})
                    .map((key, value) => MapEntry(key, value as String? ?? '')),
            importSourceId: importSourceId.isEmpty
                ? '1pux:$sourceUuid'
                : importSourceId,
          ),
        ),
      );
    }
    return OnePuxParsedArchive(vaultNames: vaultNames, items: items);
  }

  static DateTime? _rustDate(Object? raw) {
    if (raw is! num || raw <= 0) return null;
    return DateTime.fromMillisecondsSinceEpoch(raw.toInt() * 1000, isUtc: true);
  }

  static OnePuxParsedItem? _parseItem(
    Map<String, dynamic> raw, {
    required String vaultName,
    required Map<String, Uint8List> fileMap,
  }) {
    final sourceUuid = (raw['uuid'] as String? ?? _uuid.v4()).trim();
    final categoryUuid = (raw['categoryUuid'] as String? ?? '001').trim();
    final favIndex = (raw['favIndex'] as num?)?.toInt() ?? 0;
    final createdSec = (raw['createdAt'] as num?)?.toInt();
    final updatedSec = (raw['updatedAt'] as num?)?.toInt();
    final now = DateTime.now().toUtc();
    final createdAt = createdSec != null && createdSec > 0
        ? DateTime.fromMillisecondsSinceEpoch(createdSec * 1000, isUtc: true)
        : now;
    final updatedAt = updatedSec != null && updatedSec > 0
        ? DateTime.fromMillisecondsSinceEpoch(updatedSec * 1000, isUtc: true)
        : createdAt;

    final overview = raw['overview'] as Map<String, dynamic>? ?? const {};
    final details = raw['details'] as Map<String, dynamic>? ?? const {};

    final title = (overview['title'] as String? ?? '').trim();
    final urls = <String>[];
    final primaryUrl = (overview['url'] as String? ?? '').trim();
    if (primaryUrl.isNotEmpty) urls.add(primaryUrl);
    final extraUrls = (overview['urls'] as List<dynamic>? ?? const [])
        .whereType<Map<String, dynamic>>();
    for (final u in extraUrls) {
      final v = (u['url'] as String? ?? '').trim();
      if (v.isNotEmpty && !urls.contains(v)) urls.add(v);
    }
    final tags = (overview['tags'] as List<dynamic>? ?? const [])
        .whereType<String>()
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();

    var username = '';
    var password = '';
    var email = '';
    var phone = '';
    var totpUri = '';
    final notes = (details['notesPlain'] as String? ?? '').trim();
    final extraFields = <String, String>{};
    final customFields = <CustomField>[];
    final attachments = <OnePuxAttachment>[];

    // 1. loginFields
    final loginFields = (details['loginFields'] as List<dynamic>? ?? const [])
        .whereType<Map<String, dynamic>>();
    for (final f in loginFields) {
      final designation = (f['designation'] as String? ?? '').toLowerCase();
      final fieldType = (f['fieldType'] as String? ?? '').toUpperCase();
      final value = (f['value'] as String? ?? '');
      if (value.isEmpty) continue;
      if (designation == 'username' && username.isEmpty) {
        username = value;
      } else if (designation == 'password' && password.isEmpty) {
        password = value;
      } else if (fieldType == 'E' && email.isEmpty) {
        email = value;
      } else {
        final label = (f['name'] as String? ?? f['id'] as String? ?? '字段')
            .trim();
        customFields.add(
          CustomField(
            id: _uuid.v4(),
            label: label.isNotEmpty ? label : '字段',
            value: value,
            isProtected: fieldType == 'P',
            fieldType: fieldType == 'P' ? 'password' : 'text',
          ),
        );
      }
    }

    // 2. passwordHistory
    final history = <PasswordHistoryEntry>[];
    final rawHist = (details['passwordHistory'] as List<dynamic>? ?? const [])
        .whereType<Map<String, dynamic>>();
    for (final h in rawHist) {
      final val = (h['value'] as String? ?? '');
      if (val.isEmpty) continue;
      final t = (h['time'] as num?)?.toInt();
      history.add(
        PasswordHistoryEntry(
          password: val,
          changedAt: t != null && t > 0
              ? DateTime.fromMillisecondsSinceEpoch(t * 1000, isUtc: true)
              : updatedAt,
        ),
      );
    }

    // 3. documentAttributes (Document items)
    final docAttr = details['documentAttributes'] as Map<String, dynamic>?;
    if (docAttr != null) {
      final att = _resolveAttachment(docAttr, fileMap);
      if (att != null) attachments.add(att);
    }

    // 4. sections -> fields
    final sections = (details['sections'] as List<dynamic>? ?? const [])
        .whereType<Map<String, dynamic>>();
    for (final sec in sections) {
      final fields = (sec['fields'] as List<dynamic>? ?? const [])
          .whereType<Map<String, dynamic>>();
      for (final field in fields) {
        final fTitle = (field['title'] as String? ?? '').trim();
        final fId = (field['id'] as String? ?? '').toLowerCase();
        final valObj = field['value'] as Map<String, dynamic>? ?? const {};

        if (valObj['totp'] is String &&
            (valObj['totp'] as String).trim().isNotEmpty) {
          totpUri = (valObj['totp'] as String).trim();
          continue;
        }
        if (valObj['file'] is Map<String, dynamic>) {
          final att = _resolveAttachment(
            valObj['file'] as Map<String, dynamic>,
            fileMap,
          );
          if (att != null) attachments.add(att);
          continue;
        }

        final strVal = _extractFieldValue(valObj);
        if (strVal.isEmpty) continue;

        final lowerTitle = fTitle.toLowerCase();
        if (categoryUuid == '002') {
          if (fId == 'cardholder' || lowerTitle.contains('cardholder')) {
            extraFields['cardholder'] = strVal;
          } else if (fId == 'ccnum' || valObj.containsKey('creditCardNumber')) {
            extraFields['cardNumber'] = strVal;
          } else if (fId == 'expiry' || valObj.containsKey('monthYear')) {
            extraFields['expiry'] = _formatMonthYear(strVal);
          } else if (fId == 'cvv' ||
              lowerTitle.contains('verification') ||
              lowerTitle.contains('cvv')) {
            extraFields['cvv'] = strVal;
          } else if (fId == 'pin') {
            extraFields['pin'] = strVal;
          } else if (fId == 'bank' || lowerTitle.contains('bank')) {
            extraFields['bankName'] = strVal;
          } else {
            customFields.add(
              CustomField(
                id: _uuid.v4(),
                label: fTitle.isNotEmpty ? fTitle : fId,
                value: strVal,
                isProtected: valObj.containsKey('concealed'),
              ),
            );
          }
        } else if (categoryUuid == '004') {
          if (fId == 'firstname' || fId == 'lastname' || lowerTitle == 'name') {
            extraFields['fullName'] = [
              extraFields['fullName'],
              strVal,
            ].where((s) => s != null && s.isNotEmpty).join(' ');
          } else if (fId == 'email' || valObj.containsKey('email')) {
            email = email.isEmpty ? strVal : email;
          } else if (fId == 'defphone' || valObj.containsKey('phone')) {
            phone = phone.isEmpty ? strVal : phone;
          } else if (fId == 'address' || valObj.containsKey('address')) {
            extraFields['address'] = strVal;
          } else if (fId == 'birthdate') {
            extraFields['birthDate'] = strVal;
          } else {
            customFields.add(
              CustomField(
                id: _uuid.v4(),
                label: fTitle.isNotEmpty ? fTitle : fId,
                value: strVal,
                isProtected: valObj.containsKey('concealed'),
              ),
            );
          }
        } else {
          final isProtected = valObj.containsKey('concealed');
          if (isProtected &&
              password.isEmpty &&
              lowerTitle.contains('password')) {
            password = strVal;
          } else {
            customFields.add(
              CustomField(
                id: _uuid.v4(),
                label: fTitle.isNotEmpty
                    ? fTitle
                    : (fId.isNotEmpty ? fId : '自定义字段'),
                value: strVal,
                isProtected: isProtected,
                fieldType: isProtected ? 'password' : 'text',
              ),
            );
          }
        }
      }
    }

    final itemType = _mapCategory(categoryUuid, attachments.isNotEmpty);
    return OnePuxParsedItem(
      sourceUuid: sourceUuid,
      vaultName: vaultName,
      itemType: itemType,
      isFavorite: favIndex > 0,
      createdAt: createdAt,
      updatedAt: updatedAt,
      attachments: attachments,
      payload: VaultItemPayload(
        title: title.isNotEmpty ? title : '1Password 条目',
        username: username,
        password: password,
        urls: urls,
        email: email,
        phone: phone,
        notes: notes,
        totpUri: totpUri,
        tags: tags,
        customFields: customFields,
        passwordHistory: history,
        extraFields: extraFields,
        importSourceId: '1pux:$sourceUuid',
      ),
    );
  }

  static VaultItemType _mapCategory(String categoryUuid, bool hasAttachments) {
    return switch (categoryUuid) {
      '001' || '005' => VaultItemType.websiteLogin,
      '002' => VaultItemType.bankCard,
      '003' => VaultItemType.secureNote,
      '004' => VaultItemType.identity,
      '006' =>
        hasAttachments
            ? VaultItemType.encryptedAttachment
            : VaultItemType.secureNote,
      '100' => VaultItemType.softwareLicense,
      '102' => VaultItemType.databaseCredential,
      '109' => VaultItemType.wifi,
      '112' => VaultItemType.apiKey,
      '114' => VaultItemType.sshKey,
      _ => VaultItemType.websiteLogin,
    };
  }

  static OnePuxAttachment? _resolveAttachment(
    Map<String, dynamic> meta,
    Map<String, Uint8List> fileMap,
  ) {
    final docId = (meta['documentId'] as String? ?? '').trim();
    final fileName = p.basename(
      (meta['fileName'] as String? ?? 'attachment.bin').trim(),
    );
    if (docId.isEmpty) return null;
    final bytes = fileMap['${docId}__$fileName'] ?? fileMap[docId];
    if (bytes == null || bytes.isEmpty) return null;
    return OnePuxAttachment(
      fileName: fileName.isNotEmpty ? fileName : 'attachment.bin',
      mimeType: _guessMime(fileName),
      bytes: bytes,
    );
  }

  static String _extractFieldValue(Map<String, dynamic> valObj) {
    for (final key in const [
      'string',
      'concealed',
      'creditCardNumber',
      'creditCardType',
      'phone',
      'url',
      'reference',
    ]) {
      final v = valObj[key];
      if (v is String && v.trim().isNotEmpty) return v.trim();
    }
    if (valObj['email'] is Map<String, dynamic>) {
      return ((valObj['email'] as Map<String, dynamic>)['email_address']
                  as String? ??
              '')
          .trim();
    }
    if (valObj['monthYear'] is num) {
      return '${valObj['monthYear']}';
    }
    if (valObj['date'] is num) {
      final sec = (valObj['date'] as num).toInt();
      return DateTime.fromMillisecondsSinceEpoch(
        sec * 1000,
        isUtc: true,
      ).toIso8601String().split('T').first;
    }
    if (valObj['address'] is Map<String, dynamic>) {
      final a = valObj['address'] as Map<String, dynamic>;
      return [a['street'], a['city'], a['state'], a['zip'], a['country']]
          .whereType<String>()
          .map((e) => e.trim())
          .where((e) => e.isNotEmpty)
          .join(', ');
    }
    return '';
  }

  static String _formatMonthYear(String raw) {
    final digits = raw.replaceAll(RegExp(r'[^0-9]'), '');
    if (digits.length == 6) {
      // YYYYMM -> MM/YY
      return '${digits.substring(4, 6)}/${digits.substring(2, 4)}';
    }
    return raw;
  }

  static String _guessMime(String fileName) {
    final ext = p.extension(fileName).toLowerCase();
    return switch (ext) {
      '.pdf' => 'application/pdf',
      '.png' => 'image/png',
      '.jpg' || '.jpeg' => 'image/jpeg',
      '.txt' => 'text/plain',
      '.json' => 'application/json',
      '.pem' || '.key' => 'application/x-pem-file',
      _ => 'application/octet-stream',
    };
  }

  /// 将解析后的 `.1pux` 归档写入 SafeCode 保险库（支持多保险库重建与附件加密落库）。
  Future<OnePuxImportReport> executeImport({
    required OnePuxParsedArchive archive,
    required String fallbackVaultId,
    bool preserveVaults = true,
    bool skipDuplicates = true,
  }) async {
    final vaultIdByName = <String, String>{};
    for (final v in _repo.vaults) {
      vaultIdByName[v.name.toLowerCase()] = v.id;
    }
    var vaultsCreated = 0;
    if (preserveVaults) {
      for (final name in archive.vaultNames) {
        final key = name.toLowerCase();
        if (!vaultIdByName.containsKey(key)) {
          final created = await _repo.createVault(name);
          vaultIdByName[key] = created.id;
          vaultsCreated++;
        }
      }
    }

    final existingSourceIds = _repo
        .listAllItems()
        .where((i) => !i.isDeleted && i.payload.importSourceId != null)
        .map((i) => i.payload.importSourceId!)
        .toSet();

    final grouped =
        <
          String,
          List<
            ({
              VaultItem item,
              List<({String fileName, String mimeType, Uint8List bytes})>
              rawAttachments,
            })
          >
        >{};

    var skipped = 0;
    var attachmentsCount = 0;

    for (final parsed in archive.items) {
      if (skipDuplicates &&
          parsed.payload.importSourceId != null &&
          existingSourceIds.contains(parsed.payload.importSourceId!)) {
        skipped++;
        continue;
      }
      final targetVaultId = preserveVaults
          ? (vaultIdByName[parsed.vaultName.toLowerCase()] ?? fallbackVaultId)
          : fallbackVaultId;
      final rawAtts = parsed.attachments
          .map(
            (a) => (fileName: a.fileName, mimeType: a.mimeType, bytes: a.bytes),
          )
          .toList();
      attachmentsCount += rawAtts.length;

      final item = VaultItem(
        id: _uuid.v4(),
        vaultId: targetVaultId,
        type: parsed.itemType,
        payload: parsed.payload,
        isFavorite: parsed.isFavorite,
        createdAt: parsed.createdAt,
        updatedAt: parsed.updatedAt,
      );
      grouped.putIfAbsent(targetVaultId, () => []).add((
        item: item,
        rawAttachments: rawAtts,
      ));
    }

    var imported = 0;
    for (final entry in grouped.entries) {
      imported += await _repo.importBatchAtomically(
        vaultId: entry.key,
        entries: entry.value,
      );
    }

    return OnePuxImportReport(
      vaultsCreated: vaultsCreated,
      itemsImported: imported,
      itemsSkipped: skipped,
      attachmentsImported: attachmentsCount,
    );
  }
}
