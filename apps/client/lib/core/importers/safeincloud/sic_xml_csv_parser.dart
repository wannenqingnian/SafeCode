import 'dart:convert';
import 'dart:typed_data';

import 'package:uuid/uuid.dart';
import 'package:xml/xml.dart';

import '../../crypto/rust_argon2_ffi.dart';
import '../../vault/vault_models.dart';
import '../../vault/vault_repository.dart';
import 'sic_models.dart';

/// SafeInCloud XML 与 CSV 安全解析器（防 XXE、无损保留未知字段、附件大小与文件名清洗）
class SicXmlCsvParser {
  static const _uuid = Uuid();
  static const int maxXmlNestingDepth = 64;

  static SicParsedDatabase parseXml(
    String xmlContent, {
    SicFileFormat sourceFormat = SicFileFormat.xml,
    int? schemaVersion,
    bool useRust = const bool.fromEnvironment('SAFECODE_RUST_BETA'),
  }) {
    if (useRust) return _readNativeXml(xmlContent, sourceFormat, schemaVersion);
    return _mapXml(_parseDartXml(xmlContent), sourceFormat, schemaVersion);
  }

  static XmlDocument _parseDartXml(String xmlContent) {
    // 严格防 XXE 与 XML 实体放大攻击（Billion Laughs）
    final upper = xmlContent.toUpperCase();
    if (upper.contains('<!DOCTYPE') || upper.contains('<!ENTITY')) {
      throw const SicImportException(
        SicImportErrorCode.xxeBlocked,
        '检测到潜在危险的 XML DOCTYPE/ENTITY 声明，已拦截以防 XXE 攻击',
      );
    }

    final XmlDocument doc;
    try {
      doc = XmlDocument.parse(xmlContent);
    } catch (e) {
      throw SicImportException(
        SicImportErrorCode.invalidFormat,
        'XML 解析失败: $e',
      );
    }

    _assertMaxDepth(doc.rootElement, 0);
    return doc;
  }

  static SicParsedDatabase _mapXml(
    XmlDocument doc,
    SicFileFormat sourceFormat,
    int? schemaVersion,
  ) {
    // 1. 解析标签映射 <label id="..." name="..."/>
    final labels = <String, String>{};
    for (final labelEl in doc.findAllElements('label')) {
      final id = labelEl.getAttribute('id') ?? '';
      final rawName = labelEl.getAttribute('name') ?? labelEl.innerText.trim();
      final name = _resolveSicString(rawName);
      if (id.isNotEmpty && name.isNotEmpty) {
        labels[id] = name;
      }
    }

    // 2. 解析卡片 <card ...>
    final cards = <SicParsedCard>[];
    final warnings = <String>[];

    for (final cardEl in doc.findAllElements('card')) {
      final sourceUuid = cardEl.getAttribute('uuid') ??
          cardEl.getAttribute('id') ??
          _uuid.v4();
      final title = _resolveSicString(cardEl.getAttribute('title')?.trim() ?? '未命名卡片');
      final isFavorite = cardEl.getAttribute('star') == 'true';
      final isDeleted = cardEl.getAttribute('deleted') == 'true';
      final isTemplate = cardEl.getAttribute('template') == 'true';
      final colorHex = _normalizeSicColor(cardEl.getAttribute('color'));
      final iconName = cardEl.getAttribute('symbol');

      final updatedAt = _parseTimestamp(
            cardEl.getAttribute('time_stamp') ??
                cardEl.getAttribute('modified'),
          ) ??
          DateTime.now().toUtc();
      final createdAt = _parseTimestamp(
            cardEl.getAttribute('created') ??
                cardEl.getAttribute('prev_time_stamp'),
          ) ??
          updatedAt;

      String username = '';
      String password = '';
      String email = '';
      String phone = '';
      String totpUri = '';
      final urls = <String>[];
      final tags = <String>{};
      final customFields = <CustomField>[];
      final extraFields = <String, String>{};
      final unmappedFieldNames = <String>[];
      final history = <PasswordHistoryEntry>[];
      final attachments = <SicRawAttachment>[];
      final notesBuffer = StringBuffer();

      // 标签引用 <label_id>
      for (final lid in cardEl.findElements('label_id')) {
        final mapped = labels[lid.innerText.trim()];
        if (mapped != null) tags.add(mapped);
      }
      // 兼容直接 <folder>
      for (final folderEl in cardEl.findElements('folder')) {
        final f = folderEl.innerText.trim();
        if (f.isNotEmpty) tags.add(f);
      }

      // 笔记 <notes>
      for (final noteEl in cardEl.findElements('notes')) {
        final text = noteEl.innerText;
        if (text.isNotEmpty) {
          if (notesBuffer.isNotEmpty) notesBuffer.writeln();
          notesBuffer.write(text);
        }
      }

      // 字段 <field name="..." type="...">
      for (final fieldEl in cardEl.findElements('field')) {
        final fieldName = _resolveSicString(
          (fieldEl.getAttribute('name') ?? fieldEl.getAttribute('label') ?? '')
              .trim(),
        );
        final fieldType =
            (fieldEl.getAttribute('type') ?? 'text').trim().toLowerCase();
        final value = fieldEl.innerText;
        if (value.isEmpty) continue;

        final lowerName = fieldName.toLowerCase();
        if (fieldType == 'login' ||
            lowerName == 'login' ||
            lowerName == 'username' ||
            lowerName == 'user name') {
          if (username.isEmpty) {
            username = value;
          } else {
            customFields.add(CustomField(
              id: _uuid.v4(),
              label: fieldName.isEmpty ? '登录名' : fieldName,
              value: value,
            ));
          }
        } else if (fieldType == 'password' || lowerName == 'password') {
          if (password.isEmpty) {
            password = value;
          } else {
            customFields.add(CustomField(
              id: _uuid.v4(),
              label: fieldName.isEmpty ? '密码' : fieldName,
              value: value,
              isProtected: true,
            ));
          }
        } else if (fieldType == 'website' ||
            fieldType == 'url' ||
            lowerName == 'website') {
          urls.add(value.trim());
        } else if (fieldType == 'email' || lowerName == 'email') {
          if (email.isEmpty) {
            email = value.trim();
          } else {
            customFields.add(CustomField(
              id: _uuid.v4(),
              label: fieldName.isEmpty ? '邮箱' : fieldName,
              value: value,
            ));
          }
        } else if (fieldType == 'phone' || lowerName == 'phone') {
          if (phone.isEmpty) {
            phone = value.trim();
          } else {
            customFields.add(CustomField(
              id: _uuid.v4(),
              label: fieldName.isEmpty ? '电话' : fieldName,
              value: value,
            ));
          }
        } else if (fieldType == 'one_time_password' ||
            fieldType == 'otp' ||
            lowerName == 'otp' ||
            lowerName == 'one-time password') {
          totpUri = value.trim();
        } else if (fieldType == 'note' || fieldType == 'notes') {
          if (notesBuffer.isNotEmpty) notesBuffer.writeln();
          notesBuffer.write(value);
        } else if (fieldType == 'pin' || fieldType == 'secret') {
          customFields.add(CustomField(
            id: _uuid.v4(),
            label: fieldName.isEmpty ? fieldType.toUpperCase() : fieldName,
            value: value,
            isProtected: true,
          ));
        } else if (fieldType == 'text' ||
            fieldType == 'number' ||
            fieldType == 'date' ||
            fieldType == 'expiry' ||
            fieldType == 'weblogin') {
          customFields.add(CustomField(
            id: _uuid.v4(),
            label: fieldName.isEmpty
                ? (fieldType == 'expiry' ? '有效期' : '字段')
                : fieldName,
            value: value,
          ));
        } else {
          // 未知字段类型：无损保留并在迁移报告中提示，绝不静默丢弃
          final key = fieldName.isEmpty ? 'sic_$fieldType' : '$fieldName ($fieldType)';
          extraFields[key] = value;
          unmappedFieldNames.add('$title -> $key');
        }
      }

      // 历史记录 <history><revision ...>
      for (final historyEl in cardEl.findElements('history')) {
        for (final revEl in historyEl.findElements('revision')) {
          final revDate = _parseTimestamp(revEl.getAttribute('date')) ?? updatedAt;
          for (final f in revEl.findElements('field')) {
            final fName = (f.getAttribute('name') ?? '').toLowerCase();
            if ((fName == 'password' || f.getAttribute('type') == 'password') &&
                f.innerText.isNotEmpty) {
              history.add(PasswordHistoryEntry(
                password: f.innerText,
                changedAt: revDate,
              ));
            }
          }
        }
      }

      // 附件与图片 <file> / <image>
      for (final tagName in const ['file', 'image']) {
        for (final attEl in cardEl.findElements(tagName)) {
          final rawName = attEl.getAttribute('name') ??
              (tagName == 'image' ? 'image.png' : 'attachment.bin');
          final safeName = VaultRepository.sanitizeFileName(rawName);
          final dataNode = attEl.findElements('data').firstOrNull;
          final b64 = (dataNode?.innerText ?? attEl.innerText)
              .replaceAll(RegExp(r'\s+'), '');
          if (b64.isEmpty) continue;
          try {
            final decoded = Uint8List.fromList(base64Decode(b64));
            if (decoded.length > VaultRepository.maxAttachmentBytes) {
              throw SicImportException(
                SicImportErrorCode.attachmentTooLarge,
                '卡片 "$title" 的附件 "$safeName" 超过 50 MiB 限制',
              );
            }
            attachments.add(SicRawAttachment(
              fileName: safeName,
              mimeType: tagName == 'image'
                  ? 'image/png'
                  : 'application/octet-stream',
              bytes: decoded,
            ));
          } on SicImportException {
            rethrow;
          } catch (_) {
            warnings.add('卡片 "$title" 的附件 "$safeName" Base64 解码失败');
          }
        }
      }

      final itemType = _inferItemType(
        title: title,
        urls: urls,
        password: password,
        totpUri: totpUri,
        customFields: customFields,
        notes: notesBuffer.toString(),
        attachments: attachments,
      );

      cards.add(SicParsedCard(
        sourceUuid: sourceUuid,
        title: title,
        itemType: itemType,
        isFavorite: isFavorite,
        isDeleted: isDeleted,
        isTemplate: isTemplate,
        createdAt: createdAt,
        updatedAt: updatedAt,
        attachments: attachments,
        unmappedFieldNames: unmappedFieldNames,
        payload: VaultItemPayload(
          title: title,
          username: username,
          password: password,
          urls: urls,
          email: email,
          phone: phone,
          notes: notesBuffer.toString(),
          totpUri: totpUri,
          tags: tags.toList(),
          customFields: customFields,
          passwordHistory: history,
          extraFields: extraFields,
          iconName: iconName,
          colorHex: colorHex,
          importSourceId: 'sic:$sourceUuid',
          isTemplate: isTemplate,
        ),
      ));
    }

    return SicParsedDatabase(
      format: sourceFormat,
      schemaVersion: schemaVersion,
      cards: cards,
      labels: labels,
      warnings: warnings,
    );
  }

  static SicParsedDatabase parseCsv(
    String csvContent, {
    bool useRust = const bool.fromEnvironment('SAFECODE_RUST_BETA'),
  }) {
    if (useRust) return _readNativeCsv(csvContent);
    final rows = parseCsvRows(csvContent);
    if (rows.length < 2) {
      throw const SicImportException(
        SicImportErrorCode.invalidFormat,
        'CSV 文件为空或缺少数据行',
      );
    }

    final headers = rows.first.map((h) => h.trim()).toList();
    final cards = <SicParsedCard>[];
    final now = DateTime.now().toUtc();

    for (var i = 1; i < rows.length; i++) {
      final row = rows[i];
      if (row.every((c) => c.trim().isEmpty)) continue;

      String title = '';
      String username = '';
      String password = '';
      String email = '';
      String phone = '';
      String notes = '';
      String totpUri = '';
      final urls = <String>[];
      final tags = <String>[];
      final extraFields = <String, String>{};
      final unmapped = <String>[];

      for (var c = 0; c < headers.length && c < row.length; c++) {
        final col = headers[c];
        final lower = col.toLowerCase();
        final val = row[c].trim();
        if (val.isEmpty) continue;

        if (lower == 'title' || lower == 'name' || lower == '标题') {
          title = val;
        } else if (lower == 'login' || lower == 'username' || lower == '用户名') {
          username = val;
        } else if (lower == 'password' || lower == '密码') {
          password = val;
        } else if (lower == 'website' || lower == 'url' || lower == '网址') {
          urls.add(val);
        } else if (lower == 'email' || lower == '邮箱') {
          email = val;
        } else if (lower == 'phone' || lower == '电话') {
          phone = val;
        } else if (lower == 'notes' || lower == 'note' || lower == '备注') {
          notes = val;
        } else if (lower == 'otp' || lower == 'totp' || lower == 'one-time password') {
          totpUri = val;
        } else if (lower == 'labels' || lower == 'tags' || lower == '标签') {
          tags.addAll(val.split(RegExp(r'[,;]')).map((e) => e.trim()).where((e) => e.isNotEmpty));
        } else {
          extraFields[col] = val;
          unmapped.add('${title.isEmpty ? "第${i + 1}行" : title} -> $col');
        }
      }

      if (title.isEmpty) title = urls.isNotEmpty ? urls.first : '导入条目 #$i';
      final uuid = _uuid.v4();
      cards.add(SicParsedCard(
        sourceUuid: uuid,
        title: title,
        itemType: _inferItemType(
          title: title,
          urls: urls,
          password: password,
          totpUri: totpUri,
          customFields: const [],
          notes: notes,
          attachments: const [],
        ),
        createdAt: now,
        updatedAt: now,
        unmappedFieldNames: unmapped,
        payload: VaultItemPayload(
          title: title,
          username: username,
          password: password,
          urls: urls,
          email: email,
          phone: phone,
          notes: notes,
          totpUri: totpUri,
          tags: tags,
          extraFields: extraFields,
          importSourceId: 'sic-csv:$uuid',
        ),
      ));
    }

    return SicParsedDatabase(format: SicFileFormat.csv, cards: cards);
  }

  static SicParsedDatabase _readNativeCsv(String input) {
    final rows = (_parseNative(input, csv: true) as List).cast<Map<String, dynamic>>();
    final now = DateTime.now().toUtc();
    return SicParsedDatabase(
      format: SicFileFormat.csv,
      cards: rows.map((row) {
        final uuid = _uuid.v4();
        final extraFields = {
          for (final pair in (row['extraFields'] as List).cast<List>())
            pair[0] as String: pair[1] as String,
        };
        return SicParsedCard(
          sourceUuid: uuid,
          title: row['title'] as String,
          itemType: VaultItemType.fromCode(row['itemType'] as int),
          createdAt: now,
          updatedAt: now,
          unmappedFieldNames: (row['unmappedFieldNames'] as List).cast<String>(),
          payload: VaultItemPayload.fromJson({
            ...row,
            'extraFields': extraFields,
            'importSourceId': 'sic-csv:$uuid',
          }),
        );
      }).toList(),
    );
  }

  static Object? _parseNative(String source, {required bool csv}) {
    final result = RustVaultCrypto.open().parseSafeInCloud(source, csv: csv);
    return switch (result.status) {
      0 => result.data,
      2 => throw const SicImportException(
        SicImportErrorCode.xxeBlocked, '检测到潜在危险的 XML DOCTYPE/ENTITY 声明',
      ),
      3 => throw const SicImportException(
        SicImportErrorCode.invalidFormat, '导入文件超过解析大小或结构上限',
      ),
      4 => throw const SicImportException(
        SicImportErrorCode.attachmentTooLarge, 'SafeInCloud 附件超过 50 MiB 限制',
      ),
      _ => throw SicImportException(
        SicImportErrorCode.invalidFormat, csv ? 'CSV 解析失败' : 'XML 解析失败',
      ),
    };
  }

  static SicParsedDatabase _readNativeXml(
    String input,
    SicFileFormat sourceFormat,
    int? schemaVersion,
  ) {
    final result = _parseNative(input, csv: false) as Map<String, dynamic>;
    return SicParsedDatabase(
      format: sourceFormat,
      schemaVersion: schemaVersion,
      labels: _nativePairs(result['labels']),
      warnings: (result['warnings'] as List).cast<String>(),
      cards: (result['cards'] as List).cast<Map<String, dynamic>>().map((row) {
        final uuid = row['sourceUuid'] as String? ?? _uuid.v4();
        final updatedAt = _parseTimestamp(row['updated'] as String?) ?? DateTime.now().toUtc();
        final createdAt = _parseTimestamp(row['created'] as String?) ?? updatedAt;
        return SicParsedCard(
          sourceUuid: uuid,
          title: row['title'] as String,
          itemType: VaultItemType.fromCode(row['itemType'] as int),
          isFavorite: row['isFavorite'] as bool,
          isDeleted: row['isDeleted'] as bool,
          isTemplate: row['isTemplate'] as bool,
          createdAt: createdAt,
          updatedAt: updatedAt,
          unmappedFieldNames: (row['unmappedFieldNames'] as List).cast<String>(),
          attachments: [
            for (final att in (row['attachments'] as List).cast<Map<String, dynamic>>())
              SicRawAttachment(
                fileName: att['fileName'] as String,
                mimeType: att['mimeType'] as String,
                bytes: base64Decode(att['base64'] as String),
              ),
          ],
          payload: VaultItemPayload.fromJson({
            ...row,
            'attachments': const [],
            'extraFields': _nativePairs(row['extraFields']),
            'importSourceId': 'sic:$uuid',
            'customFields': [
              for (final field in (row['customFields'] as List).cast<Map<String, dynamic>>())
                {...field, 'id': _uuid.v4()},
            ],
            'passwordHistory': [
              for (final entry in (row['passwordHistory'] as List).cast<Map<String, dynamic>>())
                PasswordHistoryEntry(
                  password: entry['password'] as String,
                  changedAt: _parseTimestamp(entry['date'] as String?) ?? updatedAt,
                ).toJson(),
            ],
          }),
        );
      }).toList(),
    );
  }

  static Map<String, String> _nativePairs(Object? encoded) => {
    for (final pair in (encoded as List).cast<List>())
      pair[0] as String: pair[1] as String,
  };

  /// RFC 4180 CSV 解析器（支持双引号内换行与转义双引号）
  static List<List<String>> parseCsvRows(String input) {
    final rows = <List<String>>[];
    var currentRow = <String>[];
    final field = StringBuffer();
    var inQuotes = false;

    final text = input.startsWith('\uFEFF') ? input.substring(1) : input;
    for (var i = 0; i < text.length; i++) {
      final ch = text[i];
      if (inQuotes) {
        if (ch == '"') {
          if (i + 1 < text.length && text[i + 1] == '"') {
            field.write('"');
            i++;
          } else {
            inQuotes = false;
          }
        } else {
          field.write(ch);
        }
      } else {
        if (ch == '"') {
          inQuotes = true;
        } else if (ch == ',') {
          currentRow.add(field.toString());
          field.clear();
        } else if (ch == '\r') {
          // 跳过 \r，由 \n 统一换行
        } else if (ch == '\n') {
          currentRow.add(field.toString());
          field.clear();
          rows.add(currentRow);
          currentRow = <String>[];
        } else {
          field.write(ch);
        }
      }
    }
    if (field.isNotEmpty || currentRow.isNotEmpty) {
      currentRow.add(field.toString());
      rows.add(currentRow);
    }
    return rows;
  }

  static String _resolveSicString(String raw) {
    if (!raw.startsWith('@string/')) return raw;
    final key = raw.substring('@string/'.length);
    const map = <String, String>{
      'busines_label': '工作',
      'business_label': '工作',
      'private_label': '私人',
      'samples_label': '示例',
      'web_accounts_label': '网站账号',
      'login_field': '登录名',
      'email_field': '邮箱',
      'password_field': '密码',
      'url_field': '网址',
      'one_time_password_field': '两步验证 (2FA)',
      'number_field': '号码',
      'owner_field': '持有人',
      'holder_field': '持卡人',
      'expires_field': '有效期',
      'cvv_field': 'CVV 安全码',
      'pin_field': 'PIN 码',
      'phone_field': '电话',
      'blocking_field': '挂失电话',
      'name_field': '姓名',
      'birthday_field': '出生日期',
      'issued_field': '签发日期',
      'bank_field': '银行',
      'account_field': '账号',
      'type_field': '类型',
      'swift_field': 'SWIFT 代码',
      'iban_field': 'IBAN',
      'class_field': '等级',
      'network_field': 'Wi-Fi 名称',
      'ip_address_field': 'IP 地址',
      'admin_password_field': '管理密码',
      'wifi_password_field': 'Wi-Fi 密码',
      'protocol_field': '协议',
      'dns_field': '主 DNS',
      'dns_2_field': '备用 DNS',
      'key_field': '密钥/激活码',
      'code_field': '密码/代码',
      'google_sample': 'Google (示例)',
      'facebook_sample': 'Facebook (示例)',
      'twitter_sample': 'Twitter (示例)',
      'laptop_sample': '笔记本电脑 (示例)',
      'passport_sample': '护照 (示例)',
      'visa_card_sample': 'Visa 银行卡 (示例)',
      'note_sample': '安全笔记 (示例)',
      'credit_card_template': '信用卡模板',
      'web_account_template': '网站账号模板',
      'email_account_template': '邮箱账号模板',
      'login_password_template': '账号密码模板',
      'code_template': '独立密码模板',
      'id_passport_template': '身份证/护照模板',
      'insurance_template': '保险模板',
      'membership_template': '会员卡模板',
      'bank_account_template': '银行账户模板',
      'driving_license_template': '驾驶证模板',
      'social_security_template': '社保卡模板',
      'wifi_router_template': 'Wi-Fi 路由器模板',
      'internet_provider_template': '宽带账号模板',
      'software_license_template': '软件许可证模板',
      'another_template': '自定义空白模板',
    };
    return map[key] ?? key.replaceAll('_', ' ');
  }

  static String? _normalizeSicColor(String? raw) {
    if (raw == null || raw.trim().isEmpty) return null;
    final lower = raw.trim().toLowerCase();
    const named = <String, String>{
      'blue': '#2563EB',
      'green': '#16A34A',
      'purple': '#7C3AED',
      'yellow': '#CA8A04',
      'orange': '#EA580C',
      'red': '#DC2626',
      'gray': '#475569',
      'grey': '#475569',
      'teal': '#0D9488',
    };
    if (named.containsKey(lower)) return named[lower];
    if (lower.startsWith('0x') && lower.length == 10) {
      return '#${lower.substring(4)}';
    }
    if (lower.startsWith('#')) return lower;
    return null;
  }

  static void _assertMaxDepth(XmlElement element, int depth) {
    if (depth > maxXmlNestingDepth) {
      throw const SicImportException(
        SicImportErrorCode.invalidFormat,
        'XML 嵌套深度超过安全上限 ($maxXmlNestingDepth)',
      );
    }
    for (final child in element.childElements) {
      _assertMaxDepth(child, depth + 1);
    }
  }

  static DateTime? _parseTimestamp(String? raw) {
    if (raw == null || raw.trim().isEmpty) return null;
    final trimmed = raw.trim();
    final asInt = int.tryParse(trimmed);
    if (asInt != null) {
      // 兼容秒级与毫秒级 Unix 时间戳
      final ms = asInt > 100000000000 ? asInt : asInt * 1000;
      return DateTime.fromMillisecondsSinceEpoch(ms, isUtc: true);
    }
    return DateTime.tryParse(trimmed)?.toUtc();
  }

  static VaultItemType _inferItemType({
    required String title,
    required List<String> urls,
    required String password,
    required String totpUri,
    required List<CustomField> customFields,
    required String notes,
    required List<SicRawAttachment> attachments,
  }) {
    final lowerTitle = title.toLowerCase();
    if (lowerTitle.contains('visa') ||
        lowerTitle.contains('mastercard') ||
        lowerTitle.contains('银行卡') ||
        lowerTitle.contains('信用卡') ||
        lowerTitle.contains('credit card')) {
      return VaultItemType.bankCard;
    }
    if (lowerTitle.contains('wifi') || lowerTitle.contains('wi-fi')) {
      return VaultItemType.wifi;
    }
    if (lowerTitle.contains('passport') ||
        lowerTitle.contains('身份证') ||
        lowerTitle.contains('护照')) {
      return VaultItemType.identity;
    }
    if (urls.isNotEmpty) return VaultItemType.websiteLogin;
    if (password.isEmpty && totpUri.isNotEmpty) return VaultItemType.totpOnly;
    if (password.isEmpty && attachments.isNotEmpty && notes.isEmpty) {
      return VaultItemType.encryptedAttachment;
    }
    if (password.isEmpty && notes.isNotEmpty) return VaultItemType.secureNote;
    return VaultItemType.websiteLogin;
  }
}
