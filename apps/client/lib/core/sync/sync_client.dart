import 'dart:convert';
import 'dart:io';

class SyncRollbackDetectedException implements Exception {
  const SyncRollbackDetectedException({
    required this.localHighestRevision,
    required this.serverRevision,
  });

  final int localHighestRevision;
  final int serverRevision;

  @override
  String toString() =>
      '检测到服务端同步版本号异常回滚 (本地高水位: $localHighestRevision, 服务端: $serverRevision)，已阻止覆盖以保护数据';
}

enum CloudSyncProvider {
  none('离线', '未开启'),
  webdav('WebDAV', 'WebDAV'),
  googleDrive('Google Drive', 'Google Drive'),
  oneDrive('OneDrive', 'OneDrive'),
  dropbox('Dropbox', 'Dropbox');

  const CloudSyncProvider(this.displayName, this.shortLabel);
  final String displayName;
  final String shortLabel;

  static CloudSyncProvider fromName(String? name) {
    return CloudSyncProvider.values.firstWhere(
      (e) => e.name == name,
      orElse: () => CloudSyncProvider.none,
    );
  }
}

class SyncConfig {
  const SyncConfig({
    this.provider = CloudSyncProvider.none,
    this.serverUrl = '',
    this.remotePath = '/SafeCode/safecode_vault.scsync',
    this.username = '',
    this.password = '',
    this.accessToken = '',
    this.refreshToken = '',
    this.oauthClientId = '',
    this.tokenExpiresAt,
    this.allowInsecureLanHttp = false,
    this.wifiOnlyAutoSync = true,
    this.autoSyncEnabled = false,
    this.autoSyncOnStartup = true,
    this.autoSyncOnChange = true,
    this.autoSyncOnResume = true,
    this.autoSyncIntervalMinutes = 0,
    this.deviceId = '',
    this.deviceName = 'Android Device',
    this.lastSyncAt,
    this.highestSeenRevision = 0,
  });

  final CloudSyncProvider provider;
  final String serverUrl;
  final String remotePath;
  final String username;
  final String password;
  final String accessToken;
  final String refreshToken;
  final String oauthClientId;
  final DateTime? tokenExpiresAt;
  final bool allowInsecureLanHttp;
  final bool wifiOnlyAutoSync;
  final bool autoSyncEnabled;
  final bool autoSyncOnStartup;
  final bool autoSyncOnChange;
  final bool autoSyncOnResume;
  final int autoSyncIntervalMinutes;
  static const autoSyncIntervals = [1, 5, 15, 30, 60, 120];
  final String deviceId;
  final String deviceName;
  final DateTime? lastSyncAt;
  final int highestSeenRevision;

  bool get isConfigured => switch (provider) {
        CloudSyncProvider.none => serverUrl.trim().isNotEmpty,
        CloudSyncProvider.webdav => serverUrl.trim().isNotEmpty,
        CloudSyncProvider.googleDrive => accessToken.trim().isNotEmpty,
        CloudSyncProvider.oneDrive => accessToken.trim().isNotEmpty,
        CloudSyncProvider.dropbox => accessToken.trim().isNotEmpty,
      };

  String get providerLabel =>
      provider == CloudSyncProvider.none ? '未开启' : provider.shortLabel;

  /// 将同步时间格式化为本地可读字符串 (YYYY-MM-DD HH:mm:ss)
  static String formatSyncTime(DateTime dt) {
    final local = dt.toLocal();
    final y = local.year.toString().padLeft(4, '0');
    final m = local.month.toString().padLeft(2, '0');
    final d = local.day.toString().padLeft(2, '0');
    final hh = local.hour.toString().padLeft(2, '0');
    final mm = local.minute.toString().padLeft(2, '0');
    final ss = local.second.toString().padLeft(2, '0');
    return '$y-$m-$d $hh:$mm:$ss';
  }

  /// 最近一次成功同步的本地时间字符串；尚未同步时返回 null
  String? get formattedLastSyncAt =>
      lastSyncAt != null ? formatSyncTime(lastSyncAt!) : null;

  SyncConfig copyWith({
    CloudSyncProvider? provider,
    String? serverUrl,
    String? remotePath,
    String? username,
    String? password,
    String? accessToken,
    String? refreshToken,
    String? oauthClientId,
    DateTime? tokenExpiresAt,
    bool? allowInsecureLanHttp,
    bool? wifiOnlyAutoSync,
    bool? autoSyncEnabled,
    bool? autoSyncOnStartup,
    bool? autoSyncOnChange,
    bool? autoSyncOnResume,
    int? autoSyncIntervalMinutes,
    String? deviceId,
    String? deviceName,
    DateTime? lastSyncAt,
    bool clearLastSyncAt = false,
    int? highestSeenRevision,
  }) {
    return SyncConfig(
      provider: provider ?? this.provider,
      serverUrl: serverUrl ?? this.serverUrl,
      remotePath: remotePath ?? this.remotePath,
      username: username ?? this.username,
      password: password ?? this.password,
      accessToken: accessToken ?? this.accessToken,
      refreshToken: refreshToken ?? this.refreshToken,
      oauthClientId: oauthClientId ?? this.oauthClientId,
      tokenExpiresAt: tokenExpiresAt ?? this.tokenExpiresAt,
      allowInsecureLanHttp: allowInsecureLanHttp ?? this.allowInsecureLanHttp,
      wifiOnlyAutoSync: wifiOnlyAutoSync ?? this.wifiOnlyAutoSync,
      autoSyncEnabled: autoSyncEnabled ?? this.autoSyncEnabled,
      autoSyncOnStartup: autoSyncOnStartup ?? this.autoSyncOnStartup,
      autoSyncOnChange: autoSyncOnChange ?? this.autoSyncOnChange,
      autoSyncOnResume: autoSyncOnResume ?? this.autoSyncOnResume,
      autoSyncIntervalMinutes: autoSyncIntervalMinutes ?? this.autoSyncIntervalMinutes,
      deviceId: deviceId ?? this.deviceId,
      deviceName: deviceName ?? this.deviceName,
      lastSyncAt: clearLastSyncAt ? null : (lastSyncAt ?? this.lastSyncAt),
      highestSeenRevision: highestSeenRevision ?? this.highestSeenRevision,
    );
  }

  Map<String, dynamic> toJson() => {
        'provider': provider.name,
        'serverUrl': serverUrl,
        'remotePath': remotePath,
        'username': username,
        'password': password,
        'accessToken': accessToken,
        'refreshToken': refreshToken,
        'oauthClientId': oauthClientId,
        'tokenExpiresAt': tokenExpiresAt?.toUtc().toIso8601String(),
        'allowInsecureLanHttp': allowInsecureLanHttp,
        'wifiOnlyAutoSync': wifiOnlyAutoSync,
        'autoSyncEnabled': autoSyncEnabled,
        'autoSyncOnStartup': autoSyncOnStartup,
        'autoSyncOnChange': autoSyncOnChange,
        'autoSyncOnResume': autoSyncOnResume,
        'autoSyncIntervalMinutes': autoSyncIntervalMinutes,
        'deviceId': deviceId,
        'deviceName': deviceName,
        'lastSyncAt': lastSyncAt?.toUtc().toIso8601String(),
        'highestSeenRevision': highestSeenRevision,
      };

  factory SyncConfig.fromJson(Map<String, dynamic> json) => SyncConfig(
        provider: CloudSyncProvider.fromName(json['provider'] as String?),
        serverUrl: json['serverUrl'] as String? ?? '',
        remotePath:
            json['remotePath'] as String? ?? '/SafeCode/safecode_vault.scsync',
        username: json['username'] as String? ?? '',
        password: json['password'] as String? ?? '',
        accessToken: json['accessToken'] as String? ?? '',
        refreshToken: json['refreshToken'] as String? ?? '',
        oauthClientId: json['oauthClientId'] as String? ?? '',
        tokenExpiresAt: json['tokenExpiresAt'] != null
            ? DateTime.tryParse(json['tokenExpiresAt'] as String)
            : null,
        allowInsecureLanHttp: json['allowInsecureLanHttp'] as bool? ?? false,
        wifiOnlyAutoSync: json['wifiOnlyAutoSync'] as bool? ?? true,
        autoSyncEnabled: json['autoSyncEnabled'] as bool? ?? false,
        autoSyncOnStartup: json['autoSyncOnStartup'] != false,
        autoSyncOnChange: json['autoSyncOnChange'] != false,
        autoSyncOnResume: json['autoSyncOnResume'] != false,
        autoSyncIntervalMinutes: autoSyncIntervals.contains(json['autoSyncIntervalMinutes'])
            ? json['autoSyncIntervalMinutes'] as int
            : 0,
        deviceId: json['deviceId'] as String? ?? '',
        deviceName: json['deviceName'] as String? ?? 'Android Device',
        lastSyncAt: json['lastSyncAt'] != null
            ? DateTime.tryParse(json['lastSyncAt'] as String)
            : null,
        highestSeenRevision: json['highestSeenRevision'] as int? ?? 0,
      );
}

class SyncDeviceInfo {
  const SyncDeviceInfo({
    required this.id,
    required this.name,
    required this.platform,
    required this.lastSeenAt,
    this.isCurrent = false,
  });

  final String id;
  final String name;
  final String platform;
  final DateTime lastSeenAt;
  final bool isCurrent;
}

class SyncPullResult {
  const SyncPullResult({
    required this.serverRevision,
    required this.changedCipherCount,
    required this.conflictCount,
  });

  final int serverRevision;
  final int changedCipherCount;
  final int conflictCount;
}

/// 端到端加密同步客户端（支持私有服务器 URL、防回滚高水位校验、冲突检测与设备会话管理）
class SyncClient {
  SyncClient({HttpClient? httpClient}) : _injectedClient = httpClient;

  final HttpClient? _injectedClient;

  static void validateServerUrl(String url) {
    final uri = Uri.tryParse(url.trim());
    if (uri == null || !uri.hasScheme || uri.host.isEmpty) {
      throw const FormatException('服务器地址格式无效');
    }
    final isLoopback = uri.host == '127.0.0.1' || uri.host == 'localhost';
    if (uri.scheme != 'https' && !isLoopback) {
      throw const FormatException('出于零知识安全要求，远程服务器必须使用 HTTPS (TLS)');
    }
  }

  /// 增量拉取密文并执行防回滚高水位线校验
  Future<SyncPullResult> pullIncremental({
    required SyncConfig config,
    required String bearerToken,
  }) async {
    validateServerUrl(config.serverUrl);
    final base = Uri.parse(config.serverUrl.trim());
    final uri = base.replace(
      path: '${base.path.replaceAll(RegExp(r'/$'), '')}/api/v1/sync/pull',
      queryParameters: {'since_revision': '${config.highestSeenRevision}'},
    );

    final client = _injectedClient ??
        (HttpClient()..connectionTimeout = const Duration(seconds: 10));
    try {
      final req = await client.getUrl(uri);
      req.headers.set('Authorization', 'Bearer $bearerToken');
      req.headers.set('Accept', 'application/json');
      final resp = await req.close();
      final body = await utf8.decodeStream(resp);

      if (resp.statusCode == 409) {
        return SyncPullResult(
          serverRevision: config.highestSeenRevision,
          changedCipherCount: 0,
          conflictCount: 1,
        );
      }
      if (resp.statusCode != 200) {
        throw HttpException('同步拉取失败: HTTP ${resp.statusCode}');
      }

      final json = jsonDecode(body) as Map<String, dynamic>;
      final serverRev = json['revision'] as int? ?? 0;
      if (serverRev < config.highestSeenRevision) {
        throw SyncRollbackDetectedException(
          localHighestRevision: config.highestSeenRevision,
          serverRevision: serverRev,
        );
      }
      final entities = (json['entities'] as List<dynamic>? ?? const []);
      return SyncPullResult(
        serverRevision: serverRev,
        changedCipherCount: entities.length,
        conflictCount: 0,
      );
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }
}
