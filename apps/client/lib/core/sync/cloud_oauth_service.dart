import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as crypto;

import '../crypto/rust_argon2_ffi.dart';
import 'sync_client.dart';

class CloudOAuthTokenResult {
  const CloudOAuthTokenResult({
    required this.accessToken,
    this.refreshToken = '',
    this.expiresAt,
  });

  final String accessToken;
  final String refreshToken;
  final DateTime? expiresAt;
}

class OAuthProviderEndpoints {
  const OAuthProviderEndpoints({
    required this.authorizeEndpoint,
    required this.tokenEndpoint,
    required this.scopes,
    required this.extraAuthParams,
  });

  final String authorizeEndpoint;
  final String tokenEndpoint;
  final String scopes;
  final Map<String, String> extraAuthParams;
}

/// 标准 OAuth 2.0 + PKCE (RFC 7636) 本地回环授权服务：
/// 支持 Google Drive / OneDrive / Dropbox 直接登录并自动换取 Access Token 与 Refresh Token。
class CloudOAuthService {
  CloudOAuthService({HttpClient? httpClient}) : _injectedClient = httpClient;

  final HttpClient? _injectedClient;

  /// 编译期注入的官方 OAuth Client ID（通过 --dart-define 注入，终端用户无需手工配置）
  static String builtInClientId(CloudSyncProvider provider) => switch (provider) {
        CloudSyncProvider.googleDrive => const String.fromEnvironment(
            'GOOGLE_OAUTH_CLIENT_ID',
            defaultValue: '',
          ),
        CloudSyncProvider.oneDrive => const String.fromEnvironment(
            'ONEDRIVE_OAUTH_CLIENT_ID',
            defaultValue: '',
          ),
        CloudSyncProvider.dropbox => const String.fromEnvironment(
            'DROPBOX_OAUTH_CLIENT_ID',
            defaultValue: '',
          ),
        _ => '',
      };

  static String resolveClientId(SyncConfig config) {
    final custom = config.oauthClientId.trim();
    if (custom.isNotEmpty) return custom;
    return builtInClientId(config.provider);
  }

  static OAuthProviderEndpoints endpointsFor(CloudSyncProvider provider) {
    return switch (provider) {
      CloudSyncProvider.googleDrive => const OAuthProviderEndpoints(
          authorizeEndpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
          tokenEndpoint: 'https://oauth2.googleapis.com/token',
          scopes: 'https://www.googleapis.com/auth/drive.appdata',
          extraAuthParams: {
            'access_type': 'offline',
            'prompt': 'consent',
          },
        ),
      CloudSyncProvider.oneDrive => const OAuthProviderEndpoints(
          authorizeEndpoint:
              'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
          tokenEndpoint:
              'https://login.microsoftonline.com/common/oauth2/v2.0/token',
          scopes: 'offline_access Files.ReadWrite.AppFolder',
          extraAuthParams: {},
        ),
      CloudSyncProvider.dropbox => const OAuthProviderEndpoints(
          authorizeEndpoint: 'https://www.dropbox.com/oauth2/authorize',
          tokenEndpoint: 'https://api.dropboxapi.com/oauth2/token',
          scopes: '',
          extraAuthParams: {
            'token_access_type': 'offline',
          },
        ),
      _ => throw const FormatException('当前同步方式不使用 OAuth 登录'),
    };
  }

  /// 生成 PKCE code_verifier 与 S256 code_challenge
  static Future<({String verifier, String challenge, String state})>
      generatePkce() async {
    if (const bool.fromEnvironment('SAFECODE_RUST_BETA') &&
        RustArgon2Ffi.isAvailable) {
      final rust = RustVaultCrypto.open();
      final verifier = base64UrlEncode(rust.randomBytes(32))
          .replaceAll('=', '');
      final challenge = base64UrlEncode(
        rust.hash(2, Uint8List.fromList(utf8.encode(verifier))),
      ).replaceAll('=', '');
      final state = base64UrlEncode(rust.randomBytes(16)).replaceAll('=', '');
      return (verifier: verifier, challenge: challenge, state: state);
    }
    final rng = Random.secure();
    String randomB64Url(int bytes) {
      final data = List<int>.generate(bytes, (_) => rng.nextInt(256));
      return base64UrlEncode(data).replaceAll('=', '');
    }

    final verifier = randomB64Url(32);
    final hash = await crypto.Sha256().hash(utf8.encode(verifier));
    final challenge = base64UrlEncode(hash.bytes).replaceAll('=', '');
    final state = randomB64Url(16);
    return (verifier: verifier, challenge: challenge, state: state);
  }

  /// 启动本地回环监听 -> 拉起浏览器登录 -> 接收授权码 -> 用 PKCE 换取 Access/Refresh Token
  Future<CloudOAuthTokenResult> signInWithLoopbackPkce({
    required CloudSyncProvider provider,
    required String clientId,
    required Future<bool> Function(String authUrl) openBrowser,
    Duration timeout = const Duration(minutes: 3),
  }) async {
    final cleanClientId = clientId.trim();
    if (cleanClientId.isEmpty) {
      throw FormatException(
        '请先填写 ${provider.displayName} 的 OAuth Client ID（回调地址填写 http://127.0.0.1）',
      );
    }

    final ep = endpointsFor(provider);
    final pkce = await generatePkce();
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final redirectUri = 'http://127.0.0.1:${server.port}/oauth/callback';

    final params = <String, String>{
      'client_id': cleanClientId,
      'redirect_uri': redirectUri,
      'response_type': 'code',
      'code_challenge': pkce.challenge,
      'code_challenge_method': 'S256',
      'state': pkce.state,
      if (ep.scopes.isNotEmpty) 'scope': ep.scopes,
      ...ep.extraAuthParams,
    };
    final authUri =
        Uri.parse(ep.authorizeEndpoint).replace(queryParameters: params);

    final codeCompleter = Completer<String>();
    final sub = server.listen((req) async {
      if (req.uri.path != '/oauth/callback') {
        req.response.statusCode = 404;
        await req.response.close();
        return;
      }
      final err = req.uri.queryParameters['error'];
      final returnedState = req.uri.queryParameters['state'];
      final code = req.uri.queryParameters['code'];

      req.response.headers.contentType = ContentType.html;
      if (err != null) {
        req.response.write(
          '<html><meta charset="utf-8"><body style="font-family:sans-serif;padding:32px;text-align:center">'
          '<h2>授权已取消或失败</h2><p>$err</p><p>请返回 SafeCode。</p></body></html>',
        );
        await req.response.close();
        if (!codeCompleter.isCompleted) {
          codeCompleter.completeError(FormatException('云盘授权失败: $err'));
        }
        return;
      }

      if (returnedState != pkce.state || code == null || code.isEmpty) {
        req.response.write(
          '<html><meta charset="utf-8"><body style="font-family:sans-serif;padding:32px;text-align:center">'
          '<h2>安全校验失败 (state 不匹配)</h2><p>请返回 SafeCode 重试。</p></body></html>',
        );
        await req.response.close();
        if (!codeCompleter.isCompleted) {
          codeCompleter.completeError(
            const FormatException('OAuth 安全校验失败（state 不匹配）'),
          );
        }
        return;
      }

      req.response.write(
        '<html><meta charset="utf-8"><body style="font-family:sans-serif;padding:32px;text-align:center">'
        '<h2>✓ ${provider.displayName} 授权成功</h2>'
        '<p>SafeCode 已收到凭证，现在可以关闭此页面并返回应用。</p></body></html>',
      );
      await req.response.close();
      if (!codeCompleter.isCompleted) {
        codeCompleter.complete(code);
      }
    });

    try {
      final launched = await openBrowser(authUri.toString());
      if (!launched) {
        throw const FormatException('无法打开系统浏览器进行云盘登录');
      }
      final code = await codeCompleter.future.timeout(
        timeout,
        onTimeout: () => throw const FormatException('等待云盘登录超时，请重试'),
      );

      return await _exchangeToken(
        tokenEndpoint: ep.tokenEndpoint,
        bodyParams: {
          'grant_type': 'authorization_code',
          'client_id': cleanClientId,
          'code': code,
          'redirect_uri': redirectUri,
          'code_verifier': pkce.verifier,
        },
      );
    } finally {
      await sub.cancel();
      await server.close(force: true);
    }
  }

  /// 当 Access Token 临近过期且存在 Refresh Token 时，自动无感刷新凭证
  Future<SyncConfig> refreshIfNeeded(SyncConfig config) async {
    if (config.provider != CloudSyncProvider.googleDrive &&
        config.provider != CloudSyncProvider.oneDrive &&
        config.provider != CloudSyncProvider.dropbox) {
      return config;
    }
    if (config.refreshToken.trim().isEmpty ||
        config.oauthClientId.trim().isEmpty) {
      return config;
    }
    final exp = config.tokenExpiresAt;
    if (exp != null &&
        exp.isAfter(DateTime.now().toUtc().add(const Duration(minutes: 2)))) {
      return config;
    }

    final ep = endpointsFor(config.provider);
    final refreshed = await _exchangeToken(
      tokenEndpoint: ep.tokenEndpoint,
      bodyParams: {
        'grant_type': 'refresh_token',
        'client_id': config.oauthClientId.trim(),
        'refresh_token': config.refreshToken.trim(),
      },
    );
    return config.copyWith(
      accessToken: refreshed.accessToken,
      refreshToken: refreshed.refreshToken.isNotEmpty
          ? refreshed.refreshToken
          : config.refreshToken,
      tokenExpiresAt: refreshed.expiresAt,
    );
  }

  Future<CloudOAuthTokenResult> _exchangeToken({
    required String tokenEndpoint,
    required Map<String, String> bodyParams,
  }) async {
    final client = _injectedClient ??
        (HttpClient()..connectionTimeout = const Duration(seconds: 15));
    try {
      final req = await client.postUrl(Uri.parse(tokenEndpoint));
      req.headers.contentType = ContentType(
        'application',
        'x-www-form-urlencoded',
        charset: 'utf-8',
      );
      final encoded = bodyParams.entries
          .map((e) =>
              '${Uri.encodeQueryComponent(e.key)}=${Uri.encodeQueryComponent(e.value)}')
          .join('&');
      req.write(encoded);
      final resp = await req.close();
      final body = await utf8.decodeStream(resp);
      if (resp.statusCode != 200) {
        throw HttpException('换取云盘凭证失败 (HTTP ${resp.statusCode}): $body');
      }
      final json = jsonDecode(body) as Map<String, dynamic>;
      final access = (json['access_token'] as String? ?? '').trim();
      if (access.isEmpty) {
        throw const FormatException('云盘未返回有效 access_token');
      }
      final refresh = (json['refresh_token'] as String? ?? '').trim();
      final expiresIn = json['expires_in'] as int?;
      final expiresAt = expiresIn != null
          ? DateTime.now().toUtc().add(Duration(seconds: expiresIn))
          : null;
      return CloudOAuthTokenResult(
        accessToken: access,
        refreshToken: refresh,
        expiresAt: expiresAt,
      );
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }
}
