import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import 'ui_translations.dart';

/// 轻量级多语言支持（简体中文、繁体中文、英文）
class AppStrings {
  const AppStrings(this.locale);

  final Locale locale;

  static const delegate = _AppStringsDelegate();
  static const supportedLocales = [
    Locale('zh', 'CN'),
    Locale('zh', 'TW'),
    Locale('en', 'US'),
  ];

  static final _placeholder = RegExp(r'\{(\d+)\}');

  String translate(String message, [List<Object?> args = const []]) {
    final translations = uiTranslations[message];
    final template = translations == null
        ? message
        : isEn
        ? translations.$1
        : isZhTw
        ? translations.$2
        : message;
    if (args.isEmpty) return template;
    return template.replaceAllMapped(_placeholder, (match) {
      final index = int.parse(match[1]!);
      return index < args.length ? '${args[index]}' : match[0]!;
    });
  }

  bool get isEn => locale.languageCode == 'en';
  bool get isZhTw =>
      locale.languageCode == 'zh' &&
      (locale.countryCode == 'TW' || locale.scriptCode == 'Hant');

  String get navVault => isEn ? 'Vault' : (isZhTw ? '保險庫' : '保险库');
  String get navGenerator => isEn ? 'Generator' : (isZhTw ? '產生器' : '生成器');
  String get navSecurity => isEn ? 'Security' : (isZhTw ? '安全中心' : '安全中心');
  String get navSettings => isEn ? 'Settings' : (isZhTw ? '設定' : '设置');

  String get vaultTitle =>
      isEn ? 'SafeCode Vault' : (isZhTw ? 'SafeCode 保險庫' : 'SafeCode 保险库');
  String get trashTitle => isEn ? 'Trash' : (isZhTw ? '資源回收筒' : '回收站');
  String get addItem => isEn ? 'New Item' : (isZhTw ? '新增項目' : '新增条目');
  String get searchHint => isEn
      ? 'Search title, username, URL, tags...'
      : (isZhTw ? '搜尋標題、帳號、網址、標籤...' : '搜索标题、用户名、网址、标签...');
  String get settingsTitle =>
      isEn ? 'Settings & Security' : (isZhTw ? '設定與安全' : '设置与安全');
  String get securityCenterTitle => isEn ? 'Security Center' : '安全中心';
  String get generatorTitle =>
      isEn ? 'Password Generator' : (isZhTw ? '密碼產生器' : '密码生成器');
}

class _AppStringsDelegate extends LocalizationsDelegate<AppStrings> {
  const _AppStringsDelegate();

  @override
  bool isSupported(Locale locale) =>
      locale.languageCode == 'zh' || locale.languageCode == 'en';

  @override
  Future<AppStrings> load(Locale locale) =>
      SynchronousFuture(AppStrings(locale));

  @override
  bool shouldReload(_AppStringsDelegate old) => false;
}

String ui(
  BuildContext context,
  String message, [
  List<Object?> args = const [],
]) {
  final strings = context.mounted
      ? Localizations.of<AppStrings>(context, AppStrings)
      : null;
  return (strings ?? const AppStrings(Locale('zh', 'CN'))).translate(
    message,
    args,
  );
}
