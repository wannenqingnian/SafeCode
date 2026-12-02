import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/services.dart' show rootBundle;
import 'package:public_suffix/public_suffix.dart';

import '../crypto/crypto_models.dart' show AeadAlgorithm;
import '../crypto/rust_argon2_ffi.dart';
import '../vault/vault_models.dart';
import '../vault/vault_repository.dart';
import 'desktop_passkey.dart';

typedef BrowserPasskeyAuthorizer = Future<bool> Function(
  String origin,
  String rpId,
  String username,
  bool creating,
  Duration remaining,
);

class PairedBrowserClient {
  PairedBrowserClient({
    required this.clientId,
    required this.clientName,
    required this.bridgeKeyBytes,
    required this.pairedAt,
  });

  final String clientId;
  final String clientName;
  final Uint8List bridgeKeyBytes;
  final DateTime pairedAt;
  int lastSeq = 0;

  void zeroize() {
    bridgeKeyBytes.fillRange(0, bridgeKeyBytes.length, 0);
  }
}

/// 桌面端 <-> 浏览器扩展本地加密桥接服务。
/// 仅监听 127.0.0.1，通过 6 位一次性配对码 + X25519 + HKDF-SHA256 + AES-256-GCM 建链。
class BrowserBridgeServer {
  BrowserBridgeServer({
    required this.repository,
    this.onVaultMutated,
    this.authorizePasskey,
    this.port = defaultPort,
  });

  static const int defaultPort = 49173;
  static const int _maxBodyBytes = 256 * 1024;
  static const Duration _pairingTtl = Duration(minutes: 5);
  static const int _maxPairingAttempts = 5;
  static const String _passwordAlphabet =
      'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#\$%^&*()-_=+';

  final VaultRepository repository;
  final Future<void> Function()? onVaultMutated;
  final BrowserPasskeyAuthorizer? authorizePasskey;
  final int port;

  final _x25519 = X25519();
  final _hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
  final _aesGcm = AesGcm.with256bits();
  final _rng = Random.secure();
  late final _rust =
      const bool.fromEnvironment('SAFECODE_RUST_BETA') &&
          RustArgon2Ffi.isAvailable
      ? RustVaultCrypto.open()
      : null;

  HttpServer? _server;
  String? _activePairingCode;
  DateTime? _pairingExpiresAt;
  int _pairingFailedAttempts = 0;
  final Map<String, PairedBrowserClient> _clients = {};
  late final Future<SuffixRules> _suffixRules = rootBundle
      .loadString('assets/public_suffix_list.dat')
      .then(SuffixRules.fromString);
  bool _passkeyPromptActive = false;

  bool get isRunning => _server != null;
  int get boundPort => _server?.port ?? port;
  List<PairedBrowserClient> get pairedClients =>
      List.unmodifiable(_clients.values);

  String? get activePairingCode {
    if (_activePairingCode == null || _pairingExpiresAt == null) return null;
    if (DateTime.now().isAfter(_pairingExpiresAt!)) {
      _clearPairingCode();
      return null;
    }
    return _activePairingCode;
  }

  Future<int> start() async {
    if (_server != null) return _server!.port;
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, port);
    _server = server;
    unawaited(server.forEach(_handleRequest));
    return server.port;
  }

  Future<void> stop() async {
    final server = _server;
    _server = null;
    _clearPairingCode();
    for (final c in _clients.values) {
      c.zeroize();
    }
    _clients.clear();
    if (server != null) {
      await server.close(force: true);
    }
  }

  /// 生成 6 位一次性配对码（有效期 5 分钟）
  String generatePairingCode() {
    final rust = _rust;
    final digits = <int>[];
    if (rust == null) {
      digits.addAll(List.generate(6, (_) => _rng.nextInt(10)));
    } else {
      while (digits.length < 6) {
        final random = rust.randomBytes(16);
        try {
          for (final byte in random) {
            // Rejection sampling keeps all ten digits equally likely.
            if (byte < 250 && digits.length < 6) digits.add(byte % 10);
          }
        } finally {
          random.fillRange(0, random.length, 0);
        }
      }
    }
    final code = digits.join();
    _activePairingCode = code;
    _pairingExpiresAt = DateTime.now().add(_pairingTtl);
    _pairingFailedAttempts = 0;
    return code;
  }

  void revokeClient(String clientId) {
    final removed = _clients.remove(clientId);
    removed?.zeroize();
  }

  void _clearPairingCode() {
    _activePairingCode = null;
    _pairingExpiresAt = null;
    _pairingFailedAttempts = 0;
  }

  static bool isAllowedOrigin(String? origin) {
    if (origin == null || origin.isEmpty) return true;
    return origin.startsWith('chrome-extension://') ||
        origin.startsWith('moz-extension://') ||
        origin.startsWith('extension://');
  }

  static bool isAllowedHost(String? host) {
    if (host == null || host.isEmpty) return false;
    final lower = host.toLowerCase();
    return lower == '127.0.0.1' ||
        lower.startsWith('127.0.0.1:') ||
        lower == 'localhost' ||
        lower.startsWith('localhost:');
  }

  static String? httpsOrigin(String? rawUrl) {
    if (rawUrl == null || rawUrl.trim().isEmpty) return null;
    final trimmed = rawUrl.trim();
    final candidate = trimmed.contains('://') ? trimmed : 'https://$trimmed';
    final uri = Uri.tryParse(candidate);
    if (uri == null ||
        uri.scheme != 'https' ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty) {
      return null;
    }
    final portSuffix = (uri.hasPort && uri.port != 443) ? ':${uri.port}' : '';
    return 'https://${uri.host.toLowerCase()}$portSuffix';
  }

  static bool matchesHttpsOrigin(String pageUrl, String itemUrl) {
    final pageOrigin = httpsOrigin(pageUrl);
    final itemOrigin = httpsOrigin(itemUrl);
    return pageOrigin != null && pageOrigin == itemOrigin;
  }

  static final RegExp _rpLabelRe = RegExp(
    r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$',
  );
  static final RegExp _base64UrlRe = RegExp(r'^[A-Za-z0-9_-]+$');

  static String? normalizeRpId(String? raw) {
    if (raw == null) return null;
    final rp = raw.trim().toLowerCase();
    if (rp.isEmpty || rp.length > 253) return null;
    if (rp == 'localhost') return rp;
    if (!rp.contains('.')) return null;
    final labels = rp.split('.');
    if (labels.any((l) => !_rpLabelRe.hasMatch(l))) return null;
    return rp;
  }

  static Uint8List? _decodeBase64UrlRange(String raw, int minLen, int maxLen) {
    if (raw.isEmpty ||
        raw.length > ((maxLen * 8 + 5) ~/ 6) ||
        !_base64UrlRe.hasMatch(raw)) {
      return null;
    }
    try {
      final padded = raw.padRight((raw.length + 3) & ~3, '=');
      final bytes = base64Url.decode(padded);
      if (bytes.length < minLen ||
          bytes.length > maxLen ||
          DesktopPasskey.encode(bytes) != raw) {
        return null;
      }
      return bytes;
    } catch (_) {
      return null;
    }
  }

  Future<void> _handleRequest(HttpRequest request) async {
    final origin = request.headers.value('origin');
    final host = request.headers.value(HttpHeaders.hostHeader);

    if (!isAllowedHost(host) || !isAllowedOrigin(origin)) {
      request.response.statusCode = HttpStatus.forbidden;
      await _writeJson(request.response, {
        'ok': false,
        'error': 'forbidden_origin',
      });
      return;
    }

    if (origin != null && origin.isNotEmpty) {
      request.response.headers.set('Access-Control-Allow-Origin', origin);
      request.response.headers.set('Vary', 'Origin');
      request.response.headers.set(
        'Access-Control-Allow-Methods',
        'GET, POST, OPTIONS',
      );
      request.response.headers.set(
        'Access-Control-Allow-Headers',
        'Content-Type',
      );
    }

    if (request.method == 'OPTIONS') {
      request.response.statusCode = HttpStatus.noContent;
      await request.response.close();
      return;
    }

    try {
      if (request.method == 'GET' && request.uri.path == '/v1/health') {
        await _writeJson(request.response, {
          'ok': true,
          'service': 'safecode-bridge',
          'version': 1,
          'pairingActive': activePairingCode != null,
          'unlocked': repository.isUnlocked,
        });
        return;
      }

      if (request.method == 'POST' && request.uri.path == '/v1/pair') {
        final body = await _readJsonBody(request);
        await _handlePair(request.response, body);
        return;
      }

      if (request.method == 'POST' && request.uri.path == '/v1/rpc') {
        final body = await _readJsonBody(request);
        await _handleRpc(request.response, body);
        return;
      }

      request.response.statusCode = HttpStatus.notFound;
      await _writeJson(request.response, {'ok': false, 'error': 'not_found'});
    } catch (e) {
      request.response.statusCode = HttpStatus.badRequest;
      await _writeJson(request.response, {'ok': false, 'error': 'bad_request'});
    }
  }

  Future<void> _handlePair(
    HttpResponse response,
    Map<String, dynamic> body,
  ) async {
    final expected = activePairingCode;
    final provided = (body['pairingCode'] as String? ?? '').replaceAll(
      RegExp(r'[^0-9]'),
      '',
    );
    if (expected == null || provided.length != 6) {
      response.statusCode = HttpStatus.unauthorized;
      await _writeJson(response, {'ok': false, 'error': 'pairing_not_active'});
      return;
    }

    if (!_constantTimeEquals(expected, provided)) {
      _pairingFailedAttempts++;
      if (_pairingFailedAttempts >= _maxPairingAttempts) {
        _clearPairingCode();
      }
      response.statusCode = HttpStatus.unauthorized;
      await _writeJson(response, {
        'ok': false,
        'error': 'invalid_pairing_code',
      });
      return;
    }

    final clientId = (body['clientId'] as String? ?? '').trim();
    final clientName = (body['clientName'] as String? ?? 'SafeCode Extension')
        .trim();
    final clientPubB64 = body['clientPublicKey'] as String? ?? '';
    if (clientId.isEmpty || clientId.length > 128 || clientPubB64.isEmpty) {
      response.statusCode = HttpStatus.badRequest;
      await _writeJson(response, {
        'ok': false,
        'error': 'invalid_client_params',
      });
      return;
    }

    final clientRaw = base64Decode(clientPubB64);
    if (clientRaw.length != 32) {
      response.statusCode = HttpStatus.badRequest;
      await _writeJson(response, {'ok': false, 'error': 'invalid_public_key'});
      return;
    }

    final (serverPublic, derivedBytes) = await _pairKeys(clientRaw, expected);

    _clients[clientId]?.zeroize();
    _clients[clientId] = PairedBrowserClient(
      clientId: clientId,
      clientName: clientName,
      bridgeKeyBytes: derivedBytes,
      pairedAt: DateTime.now().toUtc(),
    );
    _clearPairingCode();

    await _writeJson(response, {
      'ok': true,
      'clientId': clientId,
      'serverPublicKey': base64Encode(serverPublic),
    });
  }

  Future<(List<int>, Uint8List)> _pairKeys(
    Uint8List clientRaw,
    String code,
  ) async {
    final rust = _rust;
    if (rust != null) {
      final seed = rust.randomBytes(32);
      try {
        final pair = rust.x25519Keypair(seed);
        pair.privateKey.fillRange(0, pair.privateKey.length, 0);
        return (pair.publicKey, rust.deriveBridgeKey(seed, clientRaw, code));
      } finally {
        seed.fillRange(0, seed.length, 0);
      }
    }
    final clientPub = SimplePublicKey(clientRaw, type: KeyPairType.x25519);
    final serverKeyPair = await _x25519.newKeyPair();
    final serverPub = await serverKeyPair.extractPublicKey();
    final sharedSecret = await _x25519.sharedSecretKey(
      keyPair: serverKeyPair,
      remotePublicKey: clientPub,
    );
    final derivedKey = await _hkdf.deriveKey(
      secretKey: sharedSecret,
      nonce: utf8.encode(code),
      info: utf8.encode('safecode-bridge-v1'),
    );
    return (
      serverPub.bytes,
      Uint8List.fromList(await derivedKey.extractBytes()),
    );
  }

  Future<void> _handleRpc(
    HttpResponse response,
    Map<String, dynamic> body,
  ) async {
    final clientId = body['clientId'] as String? ?? '';
    final ivB64 = body['iv'] as String? ?? '';
    final ctB64 = body['ct'] as String? ?? '';
    final client = _clients[clientId];
    if (client == null) {
      response.statusCode = HttpStatus.unauthorized;
      await _writeJson(response, {'ok': false, 'error': 'unpaired_client'});
      return;
    }

    final iv = base64Decode(ivB64);
    final ctWithTag = base64Decode(ctB64);
    if (iv.length != 12 || ctWithTag.length < 16) {
      response.statusCode = HttpStatus.badRequest;
      await _writeJson(response, {'ok': false, 'error': 'invalid_cipher'});
      return;
    }

    final cipherText = Uint8List.sublistView(
      ctWithTag,
      0,
      ctWithTag.length - 16,
    );
    final tag = Uint8List.sublistView(ctWithTag, ctWithTag.length - 16);
    final rust = _rust;

    final Map<String, dynamic> reqPayload;
    try {
      final pt = rust == null
          ? await _aesGcm.decrypt(
              SecretBox(cipherText, nonce: iv, mac: Mac(tag)),
              secretKey: SecretKey(client.bridgeKeyBytes),
            )
          : rust
                .aead(
                  algorithm: AeadAlgorithm.aes256Gcm,
                  key: client.bridgeKeyBytes,
                  nonce: iv,
                  aad: Uint8List(0),
                  data: cipherText,
                  tag: tag,
                )
                .data;
      try {
        reqPayload = jsonDecode(utf8.decode(pt)) as Map<String, dynamic>;
      } finally {
        pt.fillRange(0, pt.length, 0);
      }
    } catch (_) {
      response.statusCode = HttpStatus.unauthorized;
      await _writeJson(response, {'ok': false, 'error': 'decrypt_failed'});
      return;
    }

    final seq = reqPayload['seq'];
    if (seq is! int || seq <= client.lastSeq) {
      response.statusCode = HttpStatus.conflict;
      await _writeJson(response, {'ok': false, 'error': 'replay_detected'});
      return;
    }
    client.lastSeq = seq;

    final method = reqPayload['method'] as String? ?? '';
    final params = (reqPayload['params'] as Map<String, dynamic>?) ?? const {};
    final result = await _dispatchRpc(client, method, params);
    if (_clients[clientId] != client) {
      response.statusCode = HttpStatus.unauthorized;
      await _writeJson(response, {'ok': false, 'error': 'unpaired_client'});
      return;
    }

    final respIv =
        rust?.randomBytes(12) ??
        Uint8List.fromList(List.generate(12, (_) => _rng.nextInt(256)));
    final plaintext = utf8.encode(jsonEncode(result));
    final List<int> respWire;
    try {
      if (rust == null) {
        final box = await _aesGcm.encrypt(
          plaintext,
          secretKey: SecretKey(client.bridgeKeyBytes),
          nonce: respIv,
        );
        respWire = [...box.cipherText, ...box.mac.bytes];
      } else {
        final box = rust.aead(
          algorithm: AeadAlgorithm.aes256Gcm,
          key: client.bridgeKeyBytes,
          nonce: respIv,
          aad: Uint8List(0),
          data: plaintext,
        );
        respWire = [...box.data, ...box.tag!];
      }
    } finally {
      plaintext.fillRange(0, plaintext.length, 0);
    }

    await _writeJson(response, {
      'ok': true,
      'iv': base64Encode(respIv),
      'ct': base64Encode(respWire),
    });
  }

  Future<Map<String, dynamic>> _dispatchRpc(
    PairedBrowserClient client,
    String method,
    Map<String, dynamic> params,
  ) async {
    switch (method) {
      case 'status':
        return {
          'ok': true,
          'unlocked': repository.isUnlocked,
          'vaultCount': repository.isUnlocked ? repository.vaults.length : 0,
          'itemCount': repository.isUnlocked
              ? repository.listAllItems().length
              : 0,
        };
      case 'match':
        if (!repository.isUnlocked) {
          return {
            'ok': true,
            'locked': true,
            'logins': [],
            'cards': [],
            'identities': [],
          };
        }
        final url = params['url'] as String? ?? '';
        final origin = httpsOrigin(url);
        if (origin == null) {
          return {
            'ok': true,
            'locked': false,
            'logins': [],
            'cards': [],
            'identities': [],
          };
        }
        final items = repository.listAllItems().where(
          (e) =>
              !e.isDeleted && !e.payload.isArchived && e.payload.allowAutofill,
        );
        final logins = <Map<String, dynamic>>[];
        final cards = <Map<String, dynamic>>[];
        final identities = <Map<String, dynamic>>[];
        for (final item in items) {
          final p = item.payload;
          if (item.type == VaultItemType.websiteLogin) {
            if (p.urls.any((u) => matchesHttpsOrigin(url, u))) {
              logins.add({
                'id': item.id,
                'title': p.title,
                'username': p.username.isNotEmpty ? p.username : p.email,
                'password': p.password,
                'urls': p.urls,
              });
            }
          } else if (item.type == VaultItemType.bankCard) {
            cards.add({
              'id': item.id,
              'title': p.title,
              'cardholder': p.extraFields['cardholder'] ?? '',
              'cardNumber': p.extraFields['cardNumber'] ?? '',
              'expiry': p.extraFields['expiry'] ?? '',
              'cvv': p.extraFields['cvv'] ?? '',
              'bankName': p.extraFields['bankName'] ?? '',
            });
          } else if (item.type == VaultItemType.identity) {
            identities.add({
              'id': item.id,
              'title': p.title,
              'fullName': p.extraFields['fullName'] ?? p.title,
              'email': p.email,
              'phone': p.phone,
              'address': p.extraFields['address'] ?? '',
              'idNumber': p.extraFields['idNumber'] ?? '',
            });
          }
        }
        return {
          'ok': true,
          'locked': false,
          'logins': logins,
          'cards': cards,
          'identities': identities,
        };
      case 'save_credential':
        if (!repository.isUnlocked) {
          return {'ok': false, 'error': 'vault_locked'};
        }
        final url = (params['url'] as String? ?? '').trim();
        final origin = httpsOrigin(url);
        final username = (params['username'] as String? ?? '').trim();
        final password = params['password'] as String? ?? '';
        if (origin == null || password.isEmpty) {
          return {'ok': false, 'error': 'invalid_credential'};
        }
        final host = Uri.parse(origin).host;
        final title = (params['title'] as String? ?? '').trim();
        final targetVaultId = repository.vaults.first.id;
        final created = await repository.createItem(
          vaultId: targetVaultId,
          type: VaultItemType.websiteLogin,
          payload: VaultItemPayload(
            title: title.isNotEmpty ? title : host,
            username: username,
            password: password,
            urls: [origin],
          ),
        );
        await onVaultMutated?.call();
        return {'ok': true, 'id': created.id};
      case 'update_credential':
        if (!repository.isUnlocked) {
          return {'ok': false, 'error': 'vault_locked'};
        }
        final id = (params['id'] as String? ?? '').trim();
        final password = params['password'] as String? ?? '';
        if (id.isEmpty || password.isEmpty) {
          return {'ok': false, 'error': 'invalid_update'};
        }
        final existing = repository
            .listAllItems()
            .where((i) => i.id == id && !i.isDeleted)
            .firstOrNull;
        if (existing == null) {
          return {'ok': false, 'error': 'item_not_found'};
        }
        final updatedUsername = (params['username'] as String?)?.trim();
        await repository.upsertItem(
          existing.copyWith(
            payload: existing.payload.copyWith(
              username: (updatedUsername != null && updatedUsername.isNotEmpty)
                  ? updatedUsername
                  : existing.payload.username,
              password: password,
            ),
            updatedAt: DateTime.now().toUtc(),
          ),
        );
        await onVaultMutated?.call();
        return {'ok': true, 'id': existing.id};
      case 'generate_password':
        final len = ((params['length'] as int?) ?? 18).clamp(8, 64);
        final rust = _rust;
        final pwd = rust == null
            ? List.generate(
                len,
                (_) =>
                    _passwordAlphabet[_rng.nextInt(_passwordAlphabet.length)],
              ).join()
            : rust.generateSecret([
                len,
                [_passwordAlphabet],
              ], 0);
        return {'ok': true, 'password': pwd};
      case 'passkey_list':
        return _handlePasskeyList(params);
      case 'passkey_create':
      case 'passkey_sign':
        return _handlePasskeyOperation(
          client,
          params,
          creating: method == 'passkey_create',
        );
      default:
        return {'ok': false, 'error': 'unknown_method'};
    }
  }

  Future<({String origin, String rpId})?> _passkeySite(
    Map<String, dynamic> params,
  ) async {
    final rawOrigin = params['origin'];
    final rawRp = params['rpId'];
    if (rawOrigin is! String || rawRp is! String) return null;
    final origin = httpsOrigin(rawOrigin);
    final rpId = normalizeRpId(rawRp);
    if (origin == null ||
        rpId == null ||
        InternetAddress.tryParse(rpId) != null) {
      return null;
    }
    final host = Uri.parse(origin).host.toLowerCase();
    if (host != rpId && !host.endsWith('.$rpId')) return null;
    final suffix = PublicSuffix(
      urlString: 'https://$rpId',
      suffixRules: await _suffixRules,
    );
    if (!suffix.hasValidDomain()) return null;
    return (origin: origin, rpId: rpId);
  }

  Iterable<({VaultItem item, PasskeyCredential passkey})> _passkeys(
    String rpId, {
    bool forAutofill = true,
  }) sync* {
    for (final item in repository.listAllItems()) {
      if (item.isDeleted ||
          (forAutofill &&
              (item.payload.isArchived || !item.payload.allowAutofill))) {
        continue;
      }
      for (final passkey in item.payload.passkeys) {
        if (passkey.rpId.toLowerCase() == rpId) {
          yield (item: item, passkey: passkey);
        }
      }
    }
  }

  Future<Map<String, dynamic>> _handlePasskeyList(
    Map<String, dynamic> params,
  ) async {
    if (authorizePasskey == null) {
      return {'ok': false, 'error': 'passkeys_unavailable'};
    }
    final site = await _passkeySite(params);
    if (site == null) return {'ok': false, 'error': 'invalid_rp_id'};
    if (!repository.isUnlocked) {
      return {'ok': true, 'locked': true, 'passkeys': []};
    }
    final rawAllow = params['allowCredentialIds'];
    final allowSet = rawAllow is List
        ? rawAllow.whereType<String>().toSet()
        : const <String>{};
    final results = [
      for (final (:item, passkey: pk) in _passkeys(site.rpId))
        if (allowSet.isEmpty || allowSet.contains(pk.credentialId))
          {
            'itemId': item.id,
            'title': item.payload.title,
            'credentialId': pk.credentialId,
            'rpId': pk.rpId,
            'username': pk.username,
          },
    ];
    return {'ok': true, 'locked': false, 'passkeys': results};
  }

  Future<Map<String, dynamic>> _handlePasskeyOperation(
    PairedBrowserClient client,
    Map<String, dynamic> params, {
    required bool creating,
  }) async {
    final site = await _passkeySite(params);
    final verifier = authorizePasskey;
    final challenge = params['challenge'];
    final rawDeadline = params['deadline'];
    final now = DateTime.now().millisecondsSinceEpoch;
    if (site == null ||
        challenge is! String ||
        _decodeBase64UrlRange(challenge, 16, 1024) == null ||
        rawDeadline is! int ||
        rawDeadline <= now ||
        rawDeadline > now + 65000) {
      return {'ok': false, 'error': 'invalid_passkey_params'};
    }
    if (!repository.isUnlocked) {
      return {'ok': false, 'error': 'vault_locked'};
    }
    if (verifier == null ||
        _passkeyPromptActive ||
        _clients[client.clientId] != client) {
      return {'ok': false, 'error': 'verification_unavailable'};
    }
    final (:origin, :rpId) = site;
    final String username;
    final userHandle = params['userHandle'];
    final credentialId = params['credentialId'];
    PasskeyCredential? signingKey;
    if (creating) {
      final rawUsername = params['username'];
      if (rawUsername is! String ||
          rawUsername.trim().isEmpty ||
          rawUsername.length > 256 ||
          userHandle is! String ||
          _decodeBase64UrlRange(userHandle, 1, 64) == null) {
        return {'ok': false, 'error': 'invalid_passkey_params'};
      }
      username = rawUsername.trim();
    } else {
      signingKey = _passkeys(rpId)
          .where((row) => row.passkey.credentialId == credentialId)
          .firstOrNull
          ?.passkey;
      if (signingKey == null) {
        return {'ok': false, 'error': 'passkey_not_found'};
      }
      username = signingKey.username;
    }

    final sessionIsCurrent = repository.captureUnlockedSession();
    _passkeyPromptActive = true;
    try {
      final remaining = Duration(milliseconds: min(rawDeadline - now, 45000));
      if (!await verifier(origin, rpId, username, creating, remaining) ||
          !sessionIsCurrent() ||
          _clients[client.clientId] != client ||
          DateTime.now().millisecondsSinceEpoch >= rawDeadline) {
        return {'ok': false, 'error': 'verification_failed'};
      }
      if (!creating) {
        final current = _passkeys(rpId)
            .where((row) => row.passkey.credentialId == credentialId)
            .firstOrNull
            ?.passkey;
        if (current == null || current != signingKey) {
          return {'ok': false, 'error': 'passkey_not_found'};
        }
        try {
          return {
            'ok': true,
            'credential': DesktopPasskey.sign(
              passkey: current,
              origin: origin,
              challenge: challenge,
              rust: _rust,
            ),
          };
        } catch (_) {
          return {'ok': false, 'error': 'invalid_private_key'};
        }
      }
      final rawExclude = params['excludeCredentialIds'];
      if (rawExclude is List) {
        final exclude = rawExclude.whereType<String>().toSet();
        if (_passkeys(
          rpId,
          forAutofill: false,
        ).any((row) => exclude.contains(row.passkey.credentialId))) {
          return {'ok': false, 'error': 'invalid_state'};
        }
      }
      final created = DesktopPasskey.create(
        rpId: rpId,
        origin: origin,
        challenge: challenge,
        userHandle: userHandle as String,
        username: username,
        rust: _rust,
      );
      await _storePasskey(created.passkey, origin);
      return {'ok': true, 'credential': created.response};
    } finally {
      _passkeyPromptActive = false;
    }
  }

  Future<void> _storePasskey(
    PasskeyCredential newPasskey,
    String origin,
  ) async {
    final rpId = newPasskey.rpId;
    final username = newPasskey.username;
    final userHandle = newPasskey.userHandle;
    final activeItems = repository
        .listAllItems()
        .where((i) => !i.isDeleted)
        .toList();
    VaultItem? target;
    for (final item in activeItems) {
      if (item.type != VaultItemType.websiteLogin) continue;
      final p = item.payload;
      final sameRp =
          p.passkeys.any((k) => k.rpId.toLowerCase() == rpId) ||
          p.urls.any((u) {
            final itemOrigin = httpsOrigin(u);
            if (itemOrigin == null) return false;
            final h = Uri.parse(itemOrigin).host.toLowerCase();
            return h == rpId || h.endsWith('.$rpId');
          });
      if (!sameRp) continue;
      final sameUser =
          p.username.trim().toLowerCase() == username.toLowerCase() ||
          p.email.trim().toLowerCase() == username.toLowerCase() ||
          p.passkeys.any((k) => k.userHandle == userHandle);
      if (sameUser) {
        target = item;
        break;
      }
    }

    if (target != null) {
      await repository.upsertItem(
        target.copyWith(
          payload: target.payload.copyWith(
            passkeys: [...target.payload.passkeys, newPasskey],
          ),
          updatedAt: DateTime.now().toUtc(),
        ),
      );
    } else {
      final targetVaultId = repository.vaults.first.id;
      await repository.createItem(
        vaultId: targetVaultId,
        type: VaultItemType.websiteLogin,
        payload: VaultItemPayload(
          title: rpId,
          username: username,
          urls: [origin],
          passkeys: [newPasskey],
        ),
      );
    }

    await onVaultMutated?.call();
  }

  Future<Map<String, dynamic>> _readJsonBody(HttpRequest request) async {
    final builder = BytesBuilder(copy: false);
    await for (final chunk in request) {
      if (builder.length + chunk.length > _maxBodyBytes) {
        throw const FormatException('payload_too_large');
      }
      builder.add(chunk);
    }
    final decoded = jsonDecode(utf8.decode(builder.takeBytes()));
    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('invalid_json');
    }
    return decoded;
  }

  Future<void> _writeJson(
    HttpResponse response,
    Map<String, dynamic> data,
  ) async {
    response.headers.contentType = ContentType.json;
    response.write(jsonEncode(data));
    await response.close();
  }

  static bool _constantTimeEquals(String a, String b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
    }
    return diff == 0;
  }
}
