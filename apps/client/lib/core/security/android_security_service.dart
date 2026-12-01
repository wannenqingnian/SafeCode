import 'dart:async';

import 'package:flutter/services.dart';

import '../vault/vault_models.dart';

/// Android 安装更新包前校验失败的异常，[code] 对应原生侧错误码。
class ApkInstallException implements Exception {
  const ApkInstallException(this.code, this.message);

  final String code;
  final String message;

  @override
  String toString() => message;
}

/// 将原生侧安装校验错误码转换为可读、可操作的中文说明。
String describeApkInstallFailure(String code, String? nativeMessage) {
  switch (code) {
    case 'APK_SIGNATURE_MISMATCH':
      return '安装包签名与当前已安装版本不一致。这通常是因为设备上安装的是调试版或早期版本。'
          '请先在「设置 → 导入、导出与备份」创建加密备份，卸载旧版后安装新版，再从备份恢复。';
    case 'APK_PACKAGE_MISMATCH':
      return '安装包的应用标识与当前应用不一致，已拒绝安装。请从 GitHub Release 页面重新下载。';
    case 'APK_VERSION_DOWNGRADE':
      return '安装包版本低于当前已安装版本，已拒绝安装。$nativeMessage';
    case 'APK_SIGNATURE_UNREADABLE':
      return '无法读取安装包签名，文件可能已损坏，请删除后重新下载。';
    case 'APK_UNREADABLE':
      return '无法解析安装包，文件可能已损坏，请删除后重新下载。';
    case 'APK_UNTRUSTED':
      return '安装包不在应用更新目录内或不是 APK 文件，请重新下载。';
    default:
      return nativeMessage ?? '安装包校验未通过（$code）';
  }
}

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

  bool matchesItem(VaultItem item) {
    final pkg = packageName.trim().toLowerCase();
    final domain = webDomain.trim().toLowerCase();
    if (domain.isNotEmpty) {
      final target = Uri.tryParse('https://$domain');
      if (target == null) return false;
      return item.payload.urls.any((value) {
        final url = value.trim();
        final uri = Uri.tryParse(url.contains('://') ? url : 'https://$url');
        return uri != null &&
            uri.scheme == 'https' &&
            uri.userInfo.isEmpty &&
            uri.host.isNotEmpty &&
            uri.host.toLowerCase() == target.host.toLowerCase() &&
            uri.port == target.port;
      });
    }
    if (pkg.isEmpty) return false;
    return item.payload.customFields.any(
          (field) =>
              field.fieldType == 'app' &&
              InstalledAppInfo.extractPackageName(field.value).toLowerCase() ==
                  pkg,
        ) ||
        item.payload.urls.any(
          (url) =>
              InstalledAppInfo.extractPackageName(url).toLowerCase() == pkg,
        );
  }
}

class AutofillSaveRequestInfo {
  const AutofillSaveRequestInfo({
    required this.packageName,
    required this.webDomain,
    required this.username,
    required this.password,
  });

  final String packageName;
  final String webDomain;
  final String username;
  final String password;

  bool get isValid =>
      (username.isNotEmpty || password.isNotEmpty) &&
      (packageName.isNotEmpty || webDomain.isNotEmpty);

  VaultItem? findExisting(Iterable<VaultItem> items) {
    final account = username.trim();
    if (account.isEmpty) return null;
    final source = AutofillRequestInfo(
      packageName: packageName,
      webDomain: webDomain,
    );
    final matches = items
        .where((item) {
          final payload = item.payload;
          final savedAccount = payload.username.isEmpty
              ? payload.email
              : payload.username;
          return !item.isDeleted &&
              !payload.isArchived &&
              payload.allowAutofill &&
              (item.type == VaultItemType.appLogin ||
                  item.type == VaultItemType.websiteLogin) &&
              savedAccount.trim() == account &&
              source.matchesItem(item);
        })
        .take(2)
        .toList();
    return matches.length == 1 ? matches.single : null;
  }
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
      final rest = trimmed
          .substring('androidapp://'.length)
          .split('/')
          .first
          .trim();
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
    final match = RegExp(r'^(.*?)\s*\([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+\)\s*$')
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

  String get copyFeedbackText =>
      autoClearClipboard ? '已复制，${defaultClearAfter.inSeconds} 秒后自动清除' : '已复制';

  Future<void> confirmAutofillBrowser() =>
      _channel.invokeMethod<void>('confirmAutofillBrowser');

  Future<void> setAutofillInlineSuggestions(bool enabled) async {
    try {
      await _channel.invokeMethod<void>('setAutofillInlineSuggestions', {
        'enabled': enabled,
      });
    } on MissingPluginException {
      // 非 Android 测试环境忽略
    }
  }

  Future<void> setAutofillAccessibilityFallback(bool enabled) async {
    try {
      await _channel.invokeMethod<void>('setAutofillAccessibilityFallback', {
        'enabled': enabled,
      });
    } on MissingPluginException {
      // 非 Android 测试环境忽略
    }
  }

  Future<void> openAutofillAccessibilitySettings() async {
    try {
      await _channel.invokeMethod<void>('openAutofillAccessibilitySettings');
    } on MissingPluginException {
      // 非 Android 测试环境忽略
    }
  }

  Future<void> setScreenSecure(bool enabled) async {
    try {
      await _channel.invokeMethod<void>('setScreenSecure', {
        'enabled': enabled,
      });
    } on MissingPluginException {
      // 非 Android 测试环境忽略
    }
  }

  /// 复制敏感内容至剪贴板（Android 13+ 自动标记 EXTRA_IS_SENSITIVE，按开关决定是否定时清除）
  Future<void> copySensitive(String value, {Duration? clearAfter}) async {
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
      return (await _channel.invokeMethod<bool>('isBiometricAvailable')) ??
          false;
    } on MissingPluginException {
      return false;
    }
  }

  Future<bool> isBiometricEnrolled() async {
    try {
      return (await _channel.invokeMethod<bool>('isBiometricEnrolled')) ??
          false;
    } on MissingPluginException {
      return false;
    }
  }

  Future<void> enrollBiometric(Uint8List userKey) async {
    final saved = await _channel.invokeMethod<bool>('enrollBiometric', {
      'userKey': userKey,
    });
    if (saved != true) throw StateError('无法启用系统生物识别');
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

  Future<String?> getPasskeyProviderStatus() =>
      _channel.invokeMethod<String>('getPasskeyProviderStatus');

  Future<bool> isAutofillHost() async {
    try {
      return await _channel.invokeMethod<bool>('isAutofillHost') ?? false;
    } on MissingPluginException {
      return false;
    }
  }

  Future<String?> openPasskeyProviderSettings() =>
      _channel.invokeMethod<String>('openPasskeyProviderSettings');

  Future<List<({String id, String rpId, String username, bool syncable})>?>
  listDevicePasskeys() async {
    try {
      final rows = await _channel.invokeListMethod<Map<Object?, Object?>>(
        'listDevicePasskeys',
      );
      return rows
          ?.map(
            (row) => (
              id: row['id'] as String,
              rpId: row['rpId'] as String,
              username: row['username'] as String,
              syncable: row['syncable'] == true,
            ),
          )
          .toList();
    } on MissingPluginException {
      return null;
    }
  }

  /// 读取 Android 端新创建、尚未落盘到加密保险库的通行密钥
  Future<List<PasskeyCredential>> peekPendingPasskeys() async {
    try {
      final rows = await _channel.invokeListMethod<Map<Object?, Object?>>(
        'peekPendingPasskeys',
      );
      if (rows == null) return const [];
      return rows
          .map((row) {
            final createdMs = (row['createdAt'] as num?)?.toInt() ?? 0;
            return PasskeyCredential(
              credentialId: row['id'] as String? ?? '',
              rpId: row['rpId'] as String? ?? '',
              userHandle: row['userHandle'] as String? ?? '',
              username: row['username'] as String? ?? '',
              privateKeyPkcs8: row['privateKeyPkcs8'] as String? ?? '',
              createdAt: createdMs > 0
                  ? DateTime.fromMillisecondsSinceEpoch(createdMs, isUtc: true)
                  : DateTime.now().toUtc(),
            );
          })
          .where(
            (e) =>
                e.credentialId.isNotEmpty &&
                e.rpId.isNotEmpty &&
                e.privateKeyPkcs8.isNotEmpty,
          )
          .toList();
    } on MissingPluginException {
      return const [];
    } catch (_) {
      return const [];
    }
  }

  /// 确认这些通行密钥已加密落盘进保险库，清除 Android 端临时待同步队列
  Future<void> ackPendingPasskeys(List<String> ids) async {
    if (ids.isEmpty) return;
    try {
      await _channel.invokeMethod<void>('ackPendingPasskeys', {'ids': ids});
    } on MissingPluginException {
      // ignore
    } catch (_) {
      // ignore
    }
  }

  /// 将已解锁加密保险库中的可同步通行密钥推送到本机 Android 系统通行密钥提供程序
  Future<int> syncPasskeysFromVault(List<PasskeyCredential> passkeys) async {
    try {
      final payload = passkeys
          .map(
            (pk) => {
              'id': pk.credentialId,
              'rpId': pk.rpId,
              'userHandle': pk.userHandle,
              'username': pk.username,
              'privateKeyPkcs8': pk.privateKeyPkcs8,
              'createdAt': pk.createdAt.toUtc().millisecondsSinceEpoch,
            },
          )
          .toList();
      final count = await _channel.invokeMethod<int>('syncPasskeysFromVault', {
        'passkeys': payload,
      });
      return count ?? 0;
    } on MissingPluginException {
      return 0;
    } catch (_) {
      return 0;
    }
  }

  Future<void> deleteDevicePasskey(String id) async {
    try {
      await _channel.invokeMethod<void>('deleteDevicePasskey', {'id': id});
    } on MissingPluginException {
      // ignore
    }
  }

  Future<void> clearDevicePasskeys() async {
    try {
      await _channel.invokeMethod<void>('clearDevicePasskeys');
    } on MissingPluginException {
      // Device-local passkeys are available on Android only.
    }
  }

  Future<({bool supported, bool enabled, bool browserTrusted})>
  getAutofillStatus() async {
    final raw = await _channel.invokeMapMethod<String, bool>(
      'getAutofillStatus',
    );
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
      return (await _channel.invokeMethod<bool>('openExternalUrl', {
            'url': url,
          })) ??
          false;
    } on MissingPluginException {
      return false;
    }
  }

  /// 通过 Android FileProvider 唤起系统安装器安装已下载的 APK。
  /// 返回 "started" 表示已拉起安装器，"permission_required" 表示已跳转授权「安装未知应用」。
  /// 校验失败时抛出 [ApkInstallException]，[code] 为原生侧错误码，[message] 为可读说明。
  Future<String> installApk(String filePath) async {
    try {
      return (await _channel.invokeMethod<String>('installApk', {
            'path': filePath,
          })) ??
          'unsupported';
    } on MissingPluginException {
      return 'unsupported';
    } on PlatformException catch (e) {
      throw ApkInstallException(e.code, describeApkInstallFailure(e.code, e.message));
    }
  }

  Future<List<InstalledAppInfo>> getInstalledApps({
    bool forceRefresh = false,
  }) async {
    if (!forceRefresh && _cachedApps != null && _cachedApps!.isNotEmpty) {
      return _cachedApps!;
    }
    try {
      final raw = await _channel.invokeMethod<List<dynamic>>(
        'getInstalledApps',
      );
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

  Future<AutofillSaveRequestInfo?> takePendingAutofillSaveRequest() async {
    try {
      final raw = await _channel.invokeMapMethod<String, dynamic>(
        'takePendingAutofillSaveRequest',
      );
      if (raw == null) return null;
      final req = AutofillSaveRequestInfo(
        packageName: (raw['packageName'] as String? ?? '').trim(),
        webDomain: (raw['webDomain'] as String? ?? '').trim(),
        username: (raw['username'] as String? ?? '').trim(),
        password: raw['password'] as String? ?? '',
      );
      return req.isValid ? req : null;
    } on MissingPluginException {
      return null;
    }
  }

  Future<void> finishAutofillSave() async {
    try {
      await _channel.invokeMethod<void>('finishAutofillSave');
    } on MissingPluginException {
      // ignore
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
