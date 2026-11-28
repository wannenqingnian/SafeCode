import 'package:flutter/material.dart';

import 'vault_models.dart';

/// 13 种动态字段类型（对齐主流密码管理器体验）
class FieldTypeSpec {
  const FieldTypeSpec({
    required this.id,
    required this.labelZh,
    required this.icon,
    this.isSensitive = false,
  });

  final String id;
  final String labelZh;
  final IconData icon;
  final bool isSensitive;

  static const List<FieldTypeSpec> all = [
    FieldTypeSpec(id: 'text', labelZh: '文字', icon: Icons.short_text_rounded),
    FieldTypeSpec(id: 'number', labelZh: '号码', icon: Icons.tag_rounded),
    FieldTypeSpec(id: 'login', labelZh: '账号', icon: Icons.person_outline_rounded),
    FieldTypeSpec(
      id: 'password',
      labelZh: '密码',
      icon: Icons.key_rounded,
      isSensitive: true,
    ),
    FieldTypeSpec(
      id: 'totp',
      labelZh: '动态口令 (2FA)',
      icon: Icons.phonelink_lock_rounded,
    ),
    FieldTypeSpec(id: 'expiry', labelZh: '过期', icon: Icons.event_busy_rounded),
    FieldTypeSpec(id: 'url', labelZh: '网址', icon: Icons.language_rounded),
    FieldTypeSpec(id: 'email', labelZh: '电子邮件', icon: Icons.email_outlined),
    FieldTypeSpec(id: 'phone', labelZh: '电话', icon: Icons.phone_outlined),
    FieldTypeSpec(id: 'date', labelZh: '日期', icon: Icons.calendar_today_outlined),
    FieldTypeSpec(
      id: 'pin',
      labelZh: 'PIN',
      icon: Icons.dialpad_rounded,
      isSensitive: true,
    ),
    FieldTypeSpec(
      id: 'secret',
      labelZh: '秘密',
      icon: Icons.visibility_off_outlined,
      isSensitive: true,
    ),
    FieldTypeSpec(id: 'app', labelZh: '应用程序', icon: Icons.apps_rounded),
  ];

  static FieldTypeSpec byId(String id) {
    return all.firstWhere(
      (e) => e.id == id,
      orElse: () => all.first,
    );
  }
}

class TemplateFieldSpec {
  const TemplateFieldSpec(this.label, this.fieldType);

  final String label;
  final String fieldType;
}

class CardTemplate {
  const CardTemplate({
    required this.id,
    required this.name,
    required this.itemType,
    required this.icon,
    required this.fields,
    this.defaultColorHex,
  });

  final String id;
  final String name;
  final VaultItemType itemType;
  final IconData icon;
  final List<TemplateFieldSpec> fields;
  final String? defaultColorHex;

  static const CardTemplate noteTemplate = CardTemplate(
    id: 'secure_note',
    name: '安全笔记',
    itemType: VaultItemType.secureNote,
    icon: Icons.note_alt_outlined,
    defaultColorHex: '#CA8A04',
    fields: [],
  );

  /// 完整内置模板（覆盖 15 个常用生活模板 + 3 个开发者模板）
  static const List<CardTemplate> builtins = [
    CardTemplate(
      id: 'web_account',
      name: '网站账号',
      itemType: VaultItemType.websiteLogin,
      icon: Icons.language_rounded,
      defaultColorHex: '#2563EB',
      fields: [
        TemplateFieldSpec('账号', 'login'),
        TemplateFieldSpec('密码', 'password'),
        TemplateFieldSpec('网址', 'url'),
        TemplateFieldSpec('动态口令 (2FA)', 'totp'),
      ],
    ),
    CardTemplate(
      id: 'login_password',
      name: '账号密码',
      itemType: VaultItemType.appLogin,
      icon: Icons.key_rounded,
      defaultColorHex: '#475569',
      fields: [
        TemplateFieldSpec('账号', 'login'),
        TemplateFieldSpec('密码', 'password'),
      ],
    ),
    CardTemplate(
      id: 'email_account',
      name: '邮箱账号',
      itemType: VaultItemType.websiteLogin,
      icon: Icons.email_outlined,
      defaultColorHex: '#0D9488',
      fields: [
        TemplateFieldSpec('电子邮件', 'email'),
        TemplateFieldSpec('密码', 'password'),
        TemplateFieldSpec('网址', 'url'),
        TemplateFieldSpec('动态口令 (2FA)', 'totp'),
      ],
    ),
    CardTemplate(
      id: 'credit_card',
      name: '信用卡 / 银行卡',
      itemType: VaultItemType.bankCard,
      icon: Icons.credit_card_rounded,
      defaultColorHex: '#2563EB',
      fields: [
        TemplateFieldSpec('卡号', 'number'),
        TemplateFieldSpec('持卡人', 'text'),
        TemplateFieldSpec('有效期', 'expiry'),
        TemplateFieldSpec('CVV 安全码', 'pin'),
        TemplateFieldSpec('PIN 码', 'pin'),
        TemplateFieldSpec('挂失电话', 'phone'),
      ],
    ),
    CardTemplate(
      id: 'bank_account',
      name: '银行账户',
      itemType: VaultItemType.bankCard,
      icon: Icons.account_balance_rounded,
      defaultColorHex: '#16A34A',
      fields: [
        TemplateFieldSpec('银行名称', 'text'),
        TemplateFieldSpec('户名', 'text'),
        TemplateFieldSpec('账号', 'number'),
        TemplateFieldSpec('账户类型', 'text'),
        TemplateFieldSpec('SWIFT 代码', 'text'),
        TemplateFieldSpec('IBAN', 'text'),
        TemplateFieldSpec('客服电话', 'phone'),
        TemplateFieldSpec('网银登录名', 'login'),
        TemplateFieldSpec('网银密码', 'password'),
        TemplateFieldSpec('网银网址', 'url'),
      ],
    ),
    CardTemplate(
      id: 'id_passport',
      name: '身份证 / 护照',
      itemType: VaultItemType.identity,
      icon: Icons.badge_outlined,
      defaultColorHex: '#7C3AED',
      fields: [
        TemplateFieldSpec('证件号码', 'number'),
        TemplateFieldSpec('姓名', 'text'),
        TemplateFieldSpec('出生日期', 'date'),
        TemplateFieldSpec('签发日期', 'date'),
        TemplateFieldSpec('有效期', 'expiry'),
      ],
    ),
    CardTemplate(
      id: 'driving_license',
      name: '驾驶证',
      itemType: VaultItemType.identity,
      icon: Icons.directions_car_outlined,
      defaultColorHex: '#475569',
      fields: [
        TemplateFieldSpec('驾驶证号', 'text'),
        TemplateFieldSpec('姓名', 'text'),
        TemplateFieldSpec('出生日期', 'date'),
        TemplateFieldSpec('准驾车型', 'text'),
        TemplateFieldSpec('有效期', 'expiry'),
      ],
    ),
    CardTemplate(
      id: 'social_security',
      name: '社保卡',
      itemType: VaultItemType.identity,
      icon: Icons.health_and_safety_outlined,
      defaultColorHex: '#0D9488',
      fields: [
        TemplateFieldSpec('社保号码', 'number'),
        TemplateFieldSpec('姓名', 'text'),
      ],
    ),
    CardTemplate(
      id: 'wifi_router',
      name: 'Wi-Fi 路由器',
      itemType: VaultItemType.wifi,
      icon: Icons.router_outlined,
      defaultColorHex: '#2563EB',
      fields: [
        TemplateFieldSpec('Wi-Fi 名称 (SSID)', 'text'),
        TemplateFieldSpec('路由器 IP 地址', 'number'),
        TemplateFieldSpec('管理密码', 'password'),
        TemplateFieldSpec('Wi-Fi 密码', 'password'),
      ],
    ),
    CardTemplate(
      id: 'internet_provider',
      name: '宽带账号',
      itemType: VaultItemType.wifi,
      icon: Icons.settings_ethernet_rounded,
      defaultColorHex: '#475569',
      fields: [
        TemplateFieldSpec('接入协议', 'text'),
        TemplateFieldSpec('宽带账号', 'login'),
        TemplateFieldSpec('宽带密码', 'password'),
        TemplateFieldSpec('主 DNS', 'number'),
        TemplateFieldSpec('备用 DNS', 'number'),
        TemplateFieldSpec('运营商网址', 'url'),
      ],
    ),
    CardTemplate(
      id: 'software_license',
      name: '软件许可证',
      itemType: VaultItemType.softwareLicense,
      icon: Icons.verified_outlined,
      defaultColorHex: '#EA580C',
      fields: [
        TemplateFieldSpec('注册邮箱', 'email'),
        TemplateFieldSpec('账户密码', 'password'),
        TemplateFieldSpec('序列号 / 激活码', 'secret'),
        TemplateFieldSpec('官网地址', 'url'),
      ],
    ),
    CardTemplate(
      id: 'membership',
      name: '会员卡',
      itemType: VaultItemType.appLogin,
      icon: Icons.card_membership_rounded,
      defaultColorHex: '#CA8A04',
      fields: [
        TemplateFieldSpec('会员卡号', 'number'),
        TemplateFieldSpec('登录账号', 'login'),
        TemplateFieldSpec('密码', 'password'),
        TemplateFieldSpec('网址', 'url'),
        TemplateFieldSpec('客服电话', 'phone'),
      ],
    ),
    CardTemplate(
      id: 'insurance',
      name: '保险单',
      itemType: VaultItemType.identity,
      icon: Icons.verified_user_outlined,
      defaultColorHex: '#16A34A',
      fields: [
        TemplateFieldSpec('保单号', 'number'),
        TemplateFieldSpec('有效期', 'expiry'),
        TemplateFieldSpec('理赔电话', 'phone'),
      ],
    ),
    CardTemplate(
      id: 'code_only',
      name: '独立密码 / 代码',
      itemType: VaultItemType.secureNote,
      icon: Icons.lock_outline_rounded,
      defaultColorHex: '#DC2626',
      fields: [
        TemplateFieldSpec('密码 / 代码', 'password'),
      ],
    ),
    CardTemplate(
      id: 'ssh_key',
      name: 'SSH 密钥',
      itemType: VaultItemType.sshKey,
      icon: Icons.terminal_rounded,
      defaultColorHex: '#475569',
      fields: [
        TemplateFieldSpec('公钥 (Public Key)', 'text'),
        TemplateFieldSpec('私钥 (Private Key)', 'secret'),
        TemplateFieldSpec('私钥口令', 'password'),
      ],
    ),
    CardTemplate(
      id: 'api_key',
      name: 'API Key',
      itemType: VaultItemType.apiKey,
      icon: Icons.api_rounded,
      defaultColorHex: '#7C3AED',
      fields: [
        TemplateFieldSpec('API Key', 'secret'),
        TemplateFieldSpec('API Secret', 'secret'),
        TemplateFieldSpec('接口地址', 'url'),
      ],
    ),
    CardTemplate(
      id: 'database',
      name: '数据库凭据',
      itemType: VaultItemType.databaseCredential,
      icon: Icons.storage_rounded,
      defaultColorHex: '#0D9488',
      fields: [
        TemplateFieldSpec('数据库类型', 'text'),
        TemplateFieldSpec('主机地址', 'text'),
        TemplateFieldSpec('端口', 'number'),
        TemplateFieldSpec('数据库名', 'text'),
        TemplateFieldSpec('用户名', 'login'),
        TemplateFieldSpec('密码', 'password'),
      ],
    ),
    CardTemplate(
      id: 'blank_other',
      name: '其他（空白模板）',
      itemType: VaultItemType.websiteLogin,
      icon: Icons.post_add_rounded,
      defaultColorHex: '#475569',
      fields: [],
    ),
  ];
}
