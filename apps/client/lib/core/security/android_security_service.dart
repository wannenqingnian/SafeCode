import 'dart:async';

import 'package:flutter/services.dart';

class AutofillRequestInfo {
  const AutofillRequestInfo({
    required this.packageName,
    required this.webDomain,
    this.needsUsername = true,
    this.needsPassword = false,
  });

  final String packageName;
  final String webDomain;
  final bool needsUsername;
  final bool needsPassword;

  bool get isValid => packageName.isNotEmpty || webDomain.isNotEmpty;
}

class InstalledAppInfo {
  const InstalledAppInfo({
    required this.label,
    required this.packageName,
    this.iconBytes,
  });

  final String label;
  final String packageName;
  final Uint8List? iconBytes;

  String get displayValue => '$label ($packageName)';

  /// 从 "微信 (com.tencent.mm)"、"androidapp://com.tencent.mm" 或 "com.tencent.mm" 中提取包名
  static String extractPackageName(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return '';
    if (trimmed.toLowerCase().startsWith('androidapp://')) {
      final rest = trimmed.substring('androidapp://'.length).split('/').first.trim();
      if (RegExp(r'^[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_-]+)+$').hasMatch(rest)) {
        return rest;
      }
      return '';
    }
    final match = RegExp(r'\(([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_-]+)+)\)\s*$')
        .firstMatch(trimmed);
    if (match != null) return match.group(1)!;
    if (RegExp(r'^[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_-]+)+$').hasMatch(trimmed)) {
      return trimmed;
    }
    return '';
  }

  /// 从 "微信 (com.tencent.mm)" 中提取应用名称
  static String extractLabel(String raw) {
    final trimmed = raw.trim();
    final match =
        RegExp(r'^(.*?)\s*\([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+\)\s*$')
            .firstMatch(trimmed);
    if (match != null) return match.group(1)!.trim();
    return trimmed;
  }
}

/// Android 原生安全能力封装（防截屏、敏感剪贴板自动清除、Keystore 绑定生物识别、系统自动填充设置、已安装应用列表）
class AndroidSecurityService {
  static const _channel = MethodChannel('com.safecode.safecode/security');

  Timer? _clipboardClearTimer;
  List<InstalledAppInfo>? _cachedApps;
  final Map<String, InstalledAppInfo> _appsByPkg = <String, InstalledAppInfo>{};
  final Set<String> _fetchedIconPkgs = <String>{};
  bool autoClearClipboard = true;
  Duration defaultClearAfter = const Duration(seconds: 30);

  String get copyFeedbackText => autoClearClipboard
      ? '已复制，${defaultClearAfter.inSeconds} 秒后自动清除'
      : '已复制';

  Future<void> confirmAutofillBrowser() =>
      _channel.invokeMethod<void>('confirmAutofillBrowser');

  Future<void> setScreenSecure(bool enabled) async {
    try {
      await _channel.invokeMethod<void>('setScreenSecure', {'enabled': enabled});
    } on MissingPluginException {
      // 非 Android 测试环境忽略
    }
  }

  /// 复制敏感内容至剪贴板（Android 13+ 自动标记 EXTRA_IS_SENSITIVE，按开关决定是否定时清除）
  Future<void> copySensitive(
    String value, {
    Duration? clearAfter,
  }) async {
    _clipboardClearTimer?.cancel();
    try {
      await _channel.invokeMethod<void>('copySensitive', {'text': value});
    } on MissingPluginException {
      await Clipboard.setData(ClipboardData(text: value));
    }

    if (autoClearClipboard) {
      _clipboardClearTimer = Timer(clearAfter ?? defaultClearAfter, () async {
        await clearClipboard();
      });
    }
  }

  Future<void> clearClipboard() async {
    _clipboardClearTimer?.cancel();
    try {
      await _channel.invokeMethod<void>('clearClipboard');
    } on MissingPluginException {
      await Clipboard.setData(const ClipboardData(text: ''));
    }
  }

  void cancelClipboardClearTimer() {
    _clipboardClearTimer?.cancel();
    _clipboardClearTimer = null;
  }

  Future<bool> isBiometricAvailable() async {
    try {
      return (await _channel.invokeMethod<bool>('isBiometricAvailable')) ?? false;
    } on MissingPluginException {
      return false;
    }
  }

  Future<bool> isBiometricEnrolled() async {
    try {
      return (await _channel.invokeMethod<bool>('isBiometricEnrolled')) ?? false;
    } on MissingPluginException {
      return false;
    }
  }

  Future<void> enrollBiometric(Uint8List userKey) async {
    await _channel.invokeMethod<bool>('enrollBiometric', {'userKey': userKey});
  }

  Future<Uint8List> unlockWithBiometric() async {
    final key = await _channel.invokeMethod<Uint8List>('unlockWithBiometric');
    if (key == null || key.length != 32) {
      throw PlatformException(code: 'BIO_EMPTY', message: '未返回有效的解封密钥');
    }
    return key;
  }

  Future<void> clearBiometric() async {
    try {
      await _channel.invokeMethod<void>('clearBiometric');
    } on MissingPluginException {
      // ignore
    }
  }

  Future<({bool supported, bool enabled, bool browserTrusted})> getAutofillStatus() async {
    final raw = await _channel.invokeMapMethod<String, bool>('getAutofillStatus');
    return (
      supported: raw?['supported'] == true,
      enabled: raw?['enabled'] == true,
      browserTrusted: raw?['browserTrusted'] == true,
    );
  }

  Future<void> openAutofillSettings() async {
    try {
      await _channel.invokeMethod<void>('openAutofillSettings');
    } on MissingPluginException {
      // ignore
    }
  }

  Future<bool> openExternalUrl(String url) async {
    try {
      return (await _channel.invokeMethod<bool>('openExternalUrl', {'url': url})) ??
          false;
    } on MissingPluginException {
      return false;
    }
  }

  /// 通过 Android FileProvider 唤起系统安装器安装已下载的 APK。
  /// 返回 "started" 表示已拉起安装器，"permission_required" 表示已跳转授权「安装未知应用」。
  Future<String> installApk(String filePath) async {
    try {
      return (await _channel.invokeMethod<String>('installApk', {
            'path': filePath,
          })) ??
          'unsupported';
    } on MissingPluginException {
      return 'unsupported';
    }
  }

  Future<List<InstalledAppInfo>> getInstalledApps({
    bool forceRefresh = false,
  }) async {
    if (!forceRefresh && _cachedApps != null && _cachedApps!.isNotEmpty) {
      return _cachedApps!;
    }
    try {
      final raw = await _channel.invokeMethod<List<dynamic>>('getInstalledApps');
      if (raw == null) return const [];
      final apps = raw
          .whereType<Map<dynamic, dynamic>>()
          .map(
            (m) => InstalledAppInfo(
              label: (m['label'] ?? '').toString(),
              packageName: (m['packageName'] ?? '').toString(),
              iconBytes: m['icon'] is Uint8List ? m['icon'] as Uint8List : null,
            ),
          )
          .where((a) => a.label.isNotEmpty && a.packageName.isNotEmpty)
          .toList();
      _cachedApps = apps;
      for (final a in apps) {
        _appsByPkg[a.packageName] = a;
        _fetchedIconPkgs.add(a.packageName);
      }
      return apps;
    } on MissingPluginException {
      return const [];
    }
  }

  /// 按需仅预加载指定包名的应用图标（配合原生磁盘缓存，毫秒级返回，避免扫描全手机应用）
  Future<bool> prefetchIconsForPackages(Iterable<String> rawValues) async {
    final missing = <String>[];
    for (final raw in rawValues) {
      final pkg = InstalledAppInfo.extractPackageName(raw);
      if (pkg.isNotEmpty && !_fetchedIconPkgs.contains(pkg)) {
        _fetchedIconPkgs.add(pkg);
        missing.add(pkg);
      }
    }
    if (missing.isEmpty) return false;
    try {
      final raw = await _channel.invokeMethod<List<dynamic>>(
        'getAppIconsForPackages',
        {'packages': missing},
      );
      if (raw == null || raw.isEmpty) return false;
      var updated = false;
      for (final m in raw.whereType<Map<dynamic, dynamic>>()) {
        final pkg = (m['packageName'] ?? '').toString();
        final label = (m['label'] ?? '').toString();
        if (pkg.isEmpty) continue;
        _appsByPkg[pkg] = InstalledAppInfo(
          label: label.isEmpty ? pkg : label,
          packageName: pkg,
          iconBytes: m['icon'] is Uint8List ? m['icon'] as Uint8List : null,
        );
        updated = true;
      }
      return updated;
    } on MissingPluginException {
      return false;
    }
  }

  /// 按包名或展示字符串在已缓存应用列表中 O(1) 查找应用（含图标）
  InstalledAppInfo? findCachedApp(String rawValue) {
    final pkg = InstalledAppInfo.extractPackageName(rawValue);
    if (pkg.isEmpty) return null;
    final direct = _appsByPkg[pkg];
    if (direct != null) return direct;
    final apps = _cachedApps;
    if (apps == null || apps.isEmpty) return null;
    for (final a in apps) {
      if (a.packageName == pkg) {
        _appsByPkg[pkg] = a;
        return a;
      }
    }
    return null;
  }

  Future<AutofillRequestInfo?> getPendingAutofillRequest() async {
    try {
      final raw = await _channel.invokeMethod<Map<dynamic, dynamic>>(
        'getPendingAutofillRequest',
      );
      if (raw == null) return null;
      final info = AutofillRequestInfo(
        packageName: (raw['packageName'] ?? '').toString().trim(),
        webDomain: (raw['webDomain'] ?? '').toString().trim(),
        needsUsername: raw['needsUsername'] == true,
        needsPassword: raw['needsPassword'] == true,
      );
      return info.isValid ? info : null;
    } on MissingPluginException {
      return null;
    }
  }

  Future<bool> completeAutofill({
    required String username,
    required String password,
    required String title,
    String? totpCode,
  }) async {
    try {
      return (await _channel.invokeMethod<bool>('completeAutofill', {
            'username': username,
            'password': password,
            'title': title,
            'totpCode': ?totpCode,
            if (totpCode != null && autoClearClipboard)
              'totpClearAfterMs': defaultClearAfter.inMilliseconds,
          })) ??
          false;
    } on MissingPluginException {
      return false;
    }
  }

  Future<void> cancelAutofill() async {
    try {
      await _channel.invokeMethod<void>('cancelAutofill');
    } on MissingPluginException {
      // ignore
    }
  }

  void dispose() {
    _clipboardClearTimer?.cancel();
  }
}
