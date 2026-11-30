import 'package:flutter/material.dart';

/// 12 种支持存储的数据类型
enum VaultItemType {
  websiteLogin(0, '网站账号', 'Website Login', Icons.language_rounded),
  appLogin(1, '应用账号', 'App Login', Icons.apps_rounded),
  bankCard(2, '银行卡', 'Bank Card', Icons.credit_card_rounded),
  identity(3, '身份证件', 'Identity', Icons.badge_rounded),
  secureNote(4, '安全笔记', 'Secure Note', Icons.note_alt_rounded),
  wifi(5, 'Wi-Fi 密码', 'Wi-Fi', Icons.wifi_rounded),
  sshKey(6, 'SSH 密钥', 'SSH Key', Icons.terminal_rounded),
  apiKey(7, 'API Key', 'API Key', Icons.api_rounded),
  softwareLicense(8, '软件许可证', 'Software License', Icons.verified_rounded),
  databaseCredential(9, '数据库凭据', 'Database', Icons.storage_rounded),
  totpOnly(10, '双因素认证', '2FA / TOTP', Icons.phonelink_lock_rounded),
  encryptedAttachment(11, '加密附件', 'Attachment', Icons.attach_file_rounded);

  const VaultItemType(this.code, this.labelZh, this.labelEn, this.icon);

  final int code;
  final String labelZh;
  final String labelEn;
  final IconData icon;

  static VaultItemType fromCode(int code) {
    return VaultItemType.values.firstWhere(
      (e) => e.code == code,
      orElse: () => VaultItemType.websiteLogin,
    );
  }

  /// 每种数据类型的专属结构化字段定义 (key, 中文标签, 是否敏感遮罩)
  List<({String key, String label, bool sensitive})> get structuredFieldDefs {
    return switch (this) {
      VaultItemType.bankCard => const [
          (key: 'cardholder', label: '持卡人姓名', sensitive: false),
          (key: 'cardNumber', label: '卡号', sensitive: true),
          (key: 'expiry', label: '有效期 (MM/YY)', sensitive: false),
          (key: 'cvv', label: '安全码 (CVV)', sensitive: true),
          (key: 'pin', label: '交易 PIN 码', sensitive: true),
          (key: 'bankName', label: '发卡银行', sensitive: false),
        ],
      VaultItemType.identity => const [
          (key: 'fullName', label: '姓名', sensitive: false),
          (key: 'idNumber', label: '身份证号', sensitive: true),
          (key: 'passportNumber', label: '护照号', sensitive: true),
          (key: 'birthDate', label: '出生日期', sensitive: false),
          (key: 'address', label: '地址', sensitive: false),
        ],
      VaultItemType.wifi => const [
          (key: 'ssid', label: 'Wi-Fi 名称 (SSID)', sensitive: false),
          (key: 'security', label: '加密方式 (WPA3/WPA2)', sensitive: false),
          (key: 'routerIp', label: '路由器管理地址', sensitive: false),
        ],
      VaultItemType.sshKey => const [
          (key: 'publicKey', label: '公钥 (Public Key)', sensitive: false),
          (key: 'privateKey', label: '私钥 (Private Key)', sensitive: true),
          (key: 'fingerprint', label: '密钥指纹', sensitive: false),
        ],
      VaultItemType.apiKey => const [
          (key: 'apiKey', label: 'API Key', sensitive: true),
          (key: 'apiSecret', label: 'API Secret', sensitive: true),
          (key: 'endpoint', label: '接口地址 (Endpoint)', sensitive: false),
        ],
      VaultItemType.softwareLicense => const [
          (key: 'licenseKey', label: '序列号 / 激活码', sensitive: true),
          (key: 'licensee', label: '授权人', sensitive: false),
          (key: 'orderNumber', label: '订单号', sensitive: false),
          (key: 'version', label: '版本', sensitive: false),
        ],
      VaultItemType.databaseCredential => const [
          (key: 'dbType', label: '数据库类型 (PostgreSQL/MySQL...)', sensitive: false),
          (key: 'host', label: '主机地址', sensitive: false),
          (key: 'port', label: '端口', sensitive: false),
          (key: 'dbName', label: '数据库名', sensitive: false),
        ],
      _ => const [],
    };
  }
}

class CustomField {
  const CustomField({
    required this.id,
    required this.label,
    required this.value,
    this.isProtected = false,
    this.fieldType = 'text',
  });

  final String id;
  final String label;
  final String value;
  final bool isProtected;
  /// text | password | pin | number | url | email | phone | date | expiry
  final String fieldType;

  Map<String, dynamic> toJson() => {
        'id': id,
        'label': label,
        'value': value,
        'isProtected': isProtected,
        'fieldType': fieldType,
      };

  factory CustomField.fromJson(Map<String, dynamic> json) => CustomField(
        id: json['id'] as String? ?? '',
        label: json['label'] as String? ?? '',
        value: json['value'] as String? ?? '',
        isProtected: json['isProtected'] as bool? ?? false,
        fieldType: json['fieldType'] as String? ?? 'text',
      );
}

/// 卡片自定义配色与常用图标库
class VaultCardStyle {
  static const List<({String hex, String name})> palette = [
    (hex: '#2563EB', name: '深蓝'),
    (hex: '#0284C7', name: '天蓝'),
    (hex: '#0D9488', name: '青绿'),
    (hex: '#16A34A', name: '翠绿'),
    (hex: '#65A30D', name: '青柠'),
    (hex: '#CA8A04', name: '琥珀'),
    (hex: '#EA580C', name: '橙色'),
    (hex: '#DC2626', name: '中国红'),
    (hex: '#DB2777', name: '玫红'),
    (hex: '#7C3AED', name: '紫色'),
    (hex: '#4F46E5', name: '靛蓝'),
    (hex: '#475569', name: '石墨'),
  ];

  static const List<({String id, String label, IconData icon})> icons = [
    (id: 'key', label: '钥匙', icon: Icons.key_rounded),
    (id: 'lock', label: '密码锁', icon: Icons.lock_rounded),
    (id: 'shield', label: '安全盾', icon: Icons.shield_rounded),
    (id: 'globe', label: '网站', icon: Icons.public_rounded),
    (id: 'mail', label: '邮箱', icon: Icons.mail_rounded),
    (id: 'chat', label: '社交', icon: Icons.chat_bubble_rounded),
    (id: 'people', label: '账号', icon: Icons.people_alt_rounded),
    (id: 'credit_card', label: '银行卡', icon: Icons.credit_card_rounded),
    (id: 'bank', label: '银行', icon: Icons.account_balance_rounded),
    (id: 'wallet', label: '钱包', icon: Icons.account_balance_wallet_rounded),
    (id: 'shopping', label: '购物', icon: Icons.shopping_bag_rounded),
    (id: 'phone', label: '手机', icon: Icons.smartphone_rounded),
    (id: 'laptop', label: '电脑', icon: Icons.laptop_mac_rounded),
    (id: 'cloud', label: '云盘', icon: Icons.cloud_rounded),
    (id: 'wifi', label: 'Wi-Fi', icon: Icons.wifi_rounded),
    (id: 'router', label: '路由', icon: Icons.router_rounded),
    (id: 'server', label: '服务器', icon: Icons.dns_rounded),
    (id: 'database', label: '数据库', icon: Icons.storage_rounded),
    (id: 'code', label: '代码', icon: Icons.code_rounded),
    (id: 'terminal', label: '终端', icon: Icons.terminal_rounded),
    (id: 'game', label: '游戏', icon: Icons.sports_esports_rounded),
    (id: 'music', label: '音乐', icon: Icons.music_note_rounded),
    (id: 'video', label: '影音', icon: Icons.play_circle_filled_rounded),
    (id: 'camera', label: '相机', icon: Icons.photo_camera_rounded),
    (id: 'flight', label: '出行', icon: Icons.flight_rounded),
    (id: 'car', label: '汽车', icon: Icons.directions_car_rounded),
    (id: 'home', label: '家庭', icon: Icons.home_rounded),
    (id: 'work', label: '办公', icon: Icons.work_rounded),
    (id: 'school', label: '学习', icon: Icons.school_rounded),
    (id: 'badge', label: '证件', icon: Icons.badge_rounded),
    (id: 'passport', label: '护照', icon: Icons.menu_book_rounded),
    (id: 'health', label: '医疗', icon: Icons.medical_services_rounded),
    (id: 'note', label: '笔记', icon: Icons.sticky_note_2_rounded),
    (id: 'file', label: '文件', icon: Icons.description_rounded),
    (id: 'star', label: '星标', icon: Icons.star_rounded),
    (id: 'gift', label: '会员', icon: Icons.card_giftcard_rounded),
  ];

  static IconData? iconByName(String? name) {
    if (name == null || name.isEmpty) return null;
    for (final entry in icons) {
      if (entry.id == name) return entry.icon;
    }
    return null;
  }

  static Color? parseHex(String? hex) {
    if (hex == null || hex.trim().isEmpty) return null;
    final cleaned = hex.trim().replaceFirst('#', '').replaceFirst('0x', '');
    if (cleaned.length == 6) {
      final v = int.tryParse('FF$cleaned', radix: 16);
      return v == null ? null : Color(v);
    }
    if (cleaned.length == 8) {
      final v = int.tryParse(cleaned, radix: 16);
      return v == null ? null : Color(v);
    }
    return null;
  }
}

class PasswordHistoryEntry {
  const PasswordHistoryEntry({
    required this.password,
    required this.changedAt,
  });

  final String password;
  final DateTime changedAt;

  Map<String, dynamic> toJson() => {
        'password': password,
        'changedAt': changedAt.toUtc().toIso8601String(),
      };

  factory PasswordHistoryEntry.fromJson(Map<String, dynamic> json) =>
      PasswordHistoryEntry(
        password: json['password'] as String? ?? '',
        changedAt: DateTime.tryParse(json['changedAt'] as String? ?? '') ??
            DateTime.fromMillisecondsSinceEpoch(0, isUtc: true),
      );
}

class AttachmentMeta {
  const AttachmentMeta({
    required this.id,
    required this.fileName,
    required this.byteSize,
    required this.ciphertextSha256,
    required this.createdAt,
    this.mimeType = 'application/octet-stream',
  });

  final String id;
  final String fileName;
  final String mimeType;
  final int byteSize;
  final String ciphertextSha256;
  final DateTime createdAt;

  Map<String, dynamic> toJson() => {
        'id': id,
        'fileName': fileName,
        'mimeType': mimeType,
        'byteSize': byteSize,
        'ciphertextSha256': ciphertextSha256,
        'createdAt': createdAt.toUtc().toIso8601String(),
      };

  factory AttachmentMeta.fromJson(Map<String, dynamic> json) => AttachmentMeta(
        id: json['id'] as String? ?? '',
        fileName: json['fileName'] as String? ?? 'file',
        mimeType: json['mimeType'] as String? ?? 'application/octet-stream',
        byteSize: json['byteSize'] as int? ?? 0,
        ciphertextSha256: json['ciphertextSha256'] as String? ?? '',
        createdAt: DateTime.tryParse(json['createdAt'] as String? ?? '') ??
            DateTime.fromMillisecondsSinceEpoch(0, isUtc: true),
      );
}

/// 可随加密保险库跨设备同步的 WebAuthn / FIDO2 通行密钥（ES256 / secp256r1）
class PasskeyCredential {
  const PasskeyCredential({
    required this.credentialId,
    required this.rpId,
    required this.userHandle,
    required this.username,
    required this.privateKeyPkcs8,
    required this.createdAt,
  });

  /// Base64URL 编码的 32 字节凭据 ID
  final String credentialId;
  /// 依赖方域名（如 github.com）
  final String rpId;
  /// Base64URL 编码的用户句柄（1..64 字节）
  final String userHandle;
  /// 用户名 / 邮箱
  final String username;
  /// Base64URL 编码的 PKCS#8 DER EC P-256 私钥（仅存于已加密的条目载荷内）
  final String privateKeyPkcs8;
  final DateTime createdAt;

  Map<String, dynamic> toJson() => {
        'credentialId': credentialId,
        'rpId': rpId,
        'userHandle': userHandle,
        'username': username,
        'privateKeyPkcs8': privateKeyPkcs8,
        'createdAt': createdAt.toUtc().toIso8601String(),
      };

  factory PasskeyCredential.fromJson(Map<String, dynamic> json) =>
      PasskeyCredential(
        credentialId: json['credentialId'] as String? ?? '',
        rpId: json['rpId'] as String? ?? '',
        userHandle: json['userHandle'] as String? ?? '',
        username: json['username'] as String? ?? '',
        privateKeyPkcs8: json['privateKeyPkcs8'] as String? ?? '',
        createdAt: DateTime.tryParse(json['createdAt'] as String? ?? '') ??
            DateTime.fromMillisecondsSinceEpoch(0, isUtc: true),
      );
}

/// 仅存在于内存的明文条目负载，落盘前必须通过每条目独立 DEK 进行 AEAD 加密
class VaultItemPayload {
  const VaultItemPayload({
    required this.title,
    this.username = '',
    this.password = '',
    this.urls = const [],
    this.email = '',
    this.phone = '',
    this.notes = '',
    this.totpUri = '',
    this.tags = const [],
    this.customFields = const [],
    this.fieldLayout = const [],
    this.passwordHistory = const [],
    this.attachments = const [],
    this.passkeys = const [],
    this.extraFields = const {},
    this.iconName,
    this.colorHex,
    this.importSourceId,
    this.isTemplate = false,
    this.isArchived = false,
    this.allowAutofill = true,
  });

  final String title;
  final String username;
  final String password;
  final List<String> urls;
  final String email;
  final String phone;
  final String notes;
  final String totpUri;
  final List<String> tags;
  final List<CustomField> customFields;
  final List<({String key, String label})> fieldLayout;

  /// Shared field names and order for the editor and detail view.
  List<({String key, CustomField field})> get displayFields {
    final fields = <String, CustomField>{};
    void add(String key, String label, String value, String type) {
      if (value.isEmpty) return;
      fields[key] = CustomField(
        id: key, label: label, value: value, fieldType: type,
        isProtected: type == 'password',
      );
    }

    add('login', '账号', username, 'login');
    add('password', '密码', password, 'password');
    for (var i = 0; i < urls.length; i++) {
      add('url:$i', '网址', urls[i], 'url');
    }
    add('email', '电子邮件', email, 'email');
    add('phone', '电话', phone, 'phone');
    add('totp', '动态口令 (2FA)', totpUri, 'totp');
    for (final entry in extraFields.entries) {
      add('extra:${entry.key}', entry.key, entry.value, 'text');
    }
    for (var i = 0; i < customFields.length; i++) {
      fields['custom:$i'] = customFields[i];
    }
    return [
      for (final entry in fieldLayout)
        if (fields.remove(entry.key) case final field?)
          (
            key: entry.key,
            field: CustomField(
              id: field.id,
              label: entry.label,
              value: field.value,
              fieldType: field.fieldType,
              isProtected: field.isProtected,
            ),
          ),
      for (final entry in fields.entries) (key: entry.key, field: entry.value),
    ];
  }
  final List<PasswordHistoryEntry> passwordHistory;
  final List<AttachmentMeta> attachments;
  final List<PasskeyCredential> passkeys;
  final Map<String, String> extraFields;
  final String? iconName;
  final String? colorHex;
  final String? importSourceId;
  final bool isTemplate;
  final bool isArchived;
  final bool allowAutofill;

  /// 解析卡片中有效期字段（expiry / date），支持 MM/YY、MM/YYYY、YYYY-MM-DD、YYYY/MM
  DateTime? parsedExpiryDate() {
    for (final cf in customFields) {
      if (cf.fieldType == 'expiry' ||
          cf.label.contains('有效期') ||
          cf.label.toLowerCase().contains('expir')) {
        final dt = _parseExpiryString(cf.value);
        if (dt != null) return dt;
      }
    }
    return null;
  }

  static DateTime? _parseExpiryString(String raw) {
    final s = raw.trim();
    if (s.isEmpty) return null;
    final iso = DateTime.tryParse(s);
    if (iso != null) return iso;
    // MM/YY or MM/YYYY or MM-YY
    final mmyy = RegExp(r'^(\d{1,2})\s*[/\-]\s*(\d{2}|\d{4})$').firstMatch(s);
    if (mmyy != null) {
      final month = int.tryParse(mmyy.group(1)!) ?? 0;
      var year = int.tryParse(mmyy.group(2)!) ?? 0;
      if (year < 100) year += 2000;
      if (month >= 1 && month <= 12) {
        return DateTime(year, month + 1, 0); // 当月最后一天
      }
    }
    // YYYY/MM or YYYY-MM
    final yyyymm = RegExp(r'^(\d{4})\s*[/\-]\s*(\d{1,2})$').firstMatch(s);
    if (yyyymm != null) {
      final year = int.tryParse(yyyymm.group(1)!) ?? 0;
      final month = int.tryParse(yyyymm.group(2)!) ?? 0;
      if (month >= 1 && month <= 12) {
        return DateTime(year, month + 1, 0);
      }
    }
    return null;
  }

  VaultItemPayload copyWith({
    String? title,
    String? username,
    String? password,
    List<String>? urls,
    String? email,
    String? phone,
    String? notes,
    String? totpUri,
    List<String>? tags,
    List<CustomField>? customFields,
    List<({String key, String label})>? fieldLayout,
    List<PasswordHistoryEntry>? passwordHistory,
    List<AttachmentMeta>? attachments,
    List<PasskeyCredential>? passkeys,
    Map<String, String>? extraFields,
    String? iconName,
    String? colorHex,
    String? importSourceId,
    bool? isTemplate,
    bool? isArchived,
    bool? allowAutofill,
  }) {
    return VaultItemPayload(
      title: title ?? this.title,
      username: username ?? this.username,
      password: password ?? this.password,
      urls: urls ?? this.urls,
      email: email ?? this.email,
      phone: phone ?? this.phone,
      notes: notes ?? this.notes,
      totpUri: totpUri ?? this.totpUri,
      tags: tags ?? this.tags,
      customFields: customFields ?? this.customFields,
      fieldLayout: fieldLayout ?? this.fieldLayout,
      passwordHistory: passwordHistory ?? this.passwordHistory,
      attachments: attachments ?? this.attachments,
      passkeys: passkeys ?? this.passkeys,
      extraFields: extraFields ?? this.extraFields,
      iconName: iconName ?? this.iconName,
      colorHex: colorHex ?? this.colorHex,
      importSourceId: importSourceId ?? this.importSourceId,
      isTemplate: isTemplate ?? this.isTemplate,
      isArchived: isArchived ?? this.isArchived,
      allowAutofill: allowAutofill ?? this.allowAutofill,
    );
  }

  Map<String, dynamic> toJson() => {
        'title': title,
        'username': username,
        'password': password,
        'urls': urls,
        'email': email,
        'phone': phone,
        'notes': notes,
        'totpUri': totpUri,
        'tags': tags,
        'customFields': customFields.map((e) => e.toJson()).toList(),
        if (fieldLayout.isNotEmpty)
          'fieldLayout': [
            for (final entry in fieldLayout)
              {'key': entry.key, 'label': entry.label},
          ],
        'passwordHistory': passwordHistory.map((e) => e.toJson()).toList(),
        'attachments': attachments.map((e) => e.toJson()).toList(),
        if (passkeys.isNotEmpty)
          'passkeys': passkeys.map((e) => e.toJson()).toList(),
        'extraFields': extraFields,
        'iconName': iconName,
        'colorHex': colorHex,
        'importSourceId': importSourceId,
        'isTemplate': isTemplate,
        'isArchived': isArchived,
        'allowAutofill': allowAutofill,
      };

  factory VaultItemPayload.fromJson(Map<String, dynamic> json) {
    return VaultItemPayload(
      title: json['title'] as String? ?? '',
      username: json['username'] as String? ?? '',
      password: json['password'] as String? ?? '',
      urls: (json['urls'] as List<dynamic>? ?? const [])
          .map((e) => e.toString())
          .toList(),
      email: json['email'] as String? ?? '',
      phone: json['phone'] as String? ?? '',
      notes: json['notes'] as String? ?? '',
      totpUri: json['totpUri'] as String? ?? '',
      tags: (json['tags'] as List<dynamic>? ?? const [])
          .map((e) => e.toString())
          .toList(),
      customFields: (json['customFields'] as List<dynamic>? ?? const [])
          .whereType<Map<String, dynamic>>()
          .map(CustomField.fromJson)
          .toList(),
      fieldLayout: [
        for (final entry in (json['fieldLayout'] as List? ?? const [])
            .whereType<Map<String, dynamic>>())
          if (entry case {'key': final String key, 'label': final String label})
            (key: key, label: label),
      ],
      passwordHistory: (json['passwordHistory'] as List<dynamic>? ?? const [])
          .whereType<Map<String, dynamic>>()
          .map(PasswordHistoryEntry.fromJson)
          .toList(),
      attachments: (json['attachments'] as List<dynamic>? ?? const [])
          .whereType<Map<String, dynamic>>()
          .map(AttachmentMeta.fromJson)
          .toList(),
      passkeys: (json['passkeys'] as List<dynamic>? ?? const [])
          .whereType<Map<String, dynamic>>()
          .map(PasskeyCredential.fromJson)
          .toList(),
      extraFields: (json['extraFields'] as Map<String, dynamic>? ?? const {})
          .map((k, v) => MapEntry(k, v.toString())),
      iconName: json['iconName'] as String?,
      colorHex: json['colorHex'] as String?,
      importSourceId: json['importSourceId'] as String?,
      isTemplate: json['isTemplate'] as bool? ?? false,
      isArchived: json['isArchived'] as bool? ?? false,
      allowAutofill: json['allowAutofill'] as bool? ?? true,
    );
  }
}

class VaultItem {
  const VaultItem({
    required this.id,
    required this.vaultId,
    required this.type,
    required this.payload,
    required this.createdAt,
    required this.updatedAt,
    this.isFavorite = false,
    this.folderId,
    this.revision = 1,
    this.deletedAt,
  });

  final String id;
  final String vaultId;
  final VaultItemType type;
  final VaultItemPayload payload;
  final bool isFavorite;
  final String? folderId;
  final int revision;
  final DateTime createdAt;
  final DateTime updatedAt;
  final DateTime? deletedAt;

  bool get isDeleted => deletedAt != null;

  VaultItem copyWith({
    String? vaultId,
    VaultItemType? type,
    VaultItemPayload? payload,
    bool? isFavorite,
    String? folderId,
    bool clearFolderId = false,
    int? revision,
    DateTime? updatedAt,
    DateTime? deletedAt,
    bool clearDeletedAt = false,
  }) {
    return VaultItem(
      id: id,
      vaultId: vaultId ?? this.vaultId,
      type: type ?? this.type,
      payload: payload ?? this.payload,
      isFavorite: isFavorite ?? this.isFavorite,
      folderId: clearFolderId ? null : (folderId ?? this.folderId),
      revision: revision ?? this.revision,
      createdAt: createdAt,
      updatedAt: updatedAt ?? this.updatedAt,
      deletedAt: clearDeletedAt ? null : (deletedAt ?? this.deletedAt),
    );
  }
}

class VaultSummary {
  const VaultSummary({
    required this.id,
    required this.name,
    required this.isDefault,
    required this.createdAt,
    required this.updatedAt,
  });

  final String id;
  final String name;
  final bool isDefault;
  final DateTime createdAt;
  final DateTime updatedAt;
}

class VaultFolder {
  const VaultFolder({
    required this.id,
    required this.vaultId,
    required this.name,
    required this.createdAt,
    this.parentId,
  });

  final String id;
  final String vaultId;
  final String? parentId;
  final String name;
  final DateTime createdAt;
}
