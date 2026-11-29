import 'dart:convert';

import 'package:cryptography/cryptography.dart' as cryptography;
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import '../crypto/crypto_engine.dart';
import '../crypto/crypto_models.dart';

class ClientSecuritySettings {
  const ClientSecuritySettings({
    this.passwordPrefix = false,
    this.reverifyDays = 10,
    this.lockWithWindows = true,
    this.lockOnClose = true,
  });

  static const intervals = [1, 3, 7, 10, 14, 30];
  final bool passwordPrefix;
  final int reverifyDays;
  final bool lockWithWindows;
  final bool lockOnClose;

  factory ClientSecuritySettings.fromJson(Map<String, dynamic> json) =>
      ClientSecuritySettings(
        passwordPrefix: json['passwordPrefix'] == true,
        reverifyDays: intervals.contains(json['reverifyDays'])
            ? json['reverifyDays'] as int
            : 10,
        lockWithWindows: json['lockWithWindows'] != false,
        lockOnClose: json['lockOnClose'] != false,
      );

  Map<String, dynamic> toJson() => {
    'passwordPrefix': passwordPrefix,
    'reverifyDays': reverifyDays,
    'lockWithWindows': lockWithWindows,
    'lockOnClose': lockOnClose,
  };

  ClientSecuritySettings copyWith({
    bool? passwordPrefix,
    int? reverifyDays,
    bool? lockWithWindows,
    bool? lockOnClose,
  }) => ClientSecuritySettings(
    passwordPrefix: passwordPrefix ?? this.passwordPrefix,
    reverifyDays: reverifyDays ?? this.reverifyDays,
    lockWithWindows: lockWithWindows ?? this.lockWithWindows,
    lockOnClose: lockOnClose ?? this.lockOnClose,
  );
}

class WindowsSecurity {
  static const channel = MethodChannel(
    'com.safecode.safecode/windows_security',
  );
}

/// Stores device-local quick unlock material outside the portable vault.
class QuickUnlockStore {
  QuickUnlockStore(this._crypto, {FlutterSecureStorage? storage})
    : _storage =
          storage ??
          const FlutterSecureStorage(
            mOptions: MacOsOptions(usesDataProtectionKeychain: false),
            iOptions: IOSOptions(
              accessibility: KeychainAccessibility.unlocked_this_device,
            ),
          );

  static const _storageKey = 'safecode.quick_unlock.v1';

  final CryptoEngine _crypto;
  final FlutterSecureStorage _storage;
  String? _identity;
  bool hasPrefix = false;

  Future<Map<String, dynamic>> _read() async {
    final raw = await _storage.read(key: _storageKey);
    if (raw == null) return {};
    final record = jsonDecode(raw) as Map<String, dynamic>;
    if (record.containsKey('helloKey')) {
      record.remove('helloKey');
      if (record['prefixBox'] == null) {
        await _storage.delete(key: _storageKey);
      } else {
        await _storage.write(key: _storageKey, value: jsonEncode(record));
      }
    }
    return _identity != null && record['vault'] == _identity ? record : {};
  }

  void _updateAvailability(Map<String, dynamic> record) {
    hasPrefix = record['prefixBox'] is String && record['seed'] is String;
  }

  Future<void> _write(Map<String, dynamic> record) async {
    _updateAvailability({});
    if (record['prefixBox'] == null) {
      await _storage.delete(key: _storageKey);
    } else {
      await _storage.write(
        key: _storageKey,
        value: jsonEncode({...record, 'vault': _identity}),
      );
      _updateAvailability(record);
    }
  }

  Future<void> load(String? identity) async {
    _identity = identity;
    try {
      _updateAvailability(await _read());
    } catch (_) {
      _updateAvailability({});
    }
  }

  Future<void> configure({
    required ClientSecuritySettings settings,
    required Uint8List userKey,
    String? password,
  }) async {
    if (_identity == null) throw StateError('缺少保险库标识');
    final record = await _read();
    if (!settings.passwordPrefix || password != null) {
      record
        ..remove('prefixBox')
        ..remove('seed')
        ..remove('attempts');
    }
    if (settings.passwordPrefix &&
        password != null &&
        password.runes.length >= 8) {
      final seed = _crypto.generateRandomBytes(32);
      final prefix = String.fromCharCodes(password.runes.take(4));
      final wrappingKey = await _prefixKey(prefix, seed);
      try {
        final box = await _crypto.wrapKey(
          targetKey: userKey,
          wrappingKey: wrappingKey,
        );
        record.addAll({
          'prefixBox': box.toEncodedString(),
          'seed': base64Encode(seed),
          'attempts': 0,
        });
      } finally {
        _crypto.zeroize(seed);
        _crypto.zeroize(wrappingKey);
      }
    }
    await _write(record);
  }

  Future<Uint8List?> usePrefix(String prefix) async {
    if (!hasPrefix || prefix.runes.length != 4) return null;
    final record = await _read();
    if (record['prefixBox'] is! String || record['seed'] is! String) {
      _updateAvailability(record);
      return null;
    }
    final seed = base64Decode(record['seed'] as String);
    final wrappingKey = await _prefixKey(prefix, seed);
    Uint8List? key;
    try {
      try {
        key = await _crypto.unwrapKey(
          wrappedKey: EncryptedBox.fromEncodedString(
            record['prefixBox'] as String,
          ),
          wrappingKey: wrappingKey,
        );
        record['attempts'] = 0;
      } on SafeCodeCryptoException catch (error) {
        if (error.code != CryptoErrorCode.authenticationFailed) rethrow;
        final attempts = (record['attempts'] as int? ?? 0) + 1;
        record['attempts'] = attempts;
        if (attempts >= 3) {
          record
            ..remove('prefixBox')
            ..remove('seed')
            ..remove('attempts');
        }
      }
      await _write(record);
      return key;
    } catch (_) {
      if (key != null) _crypto.zeroize(key);
      rethrow;
    } finally {
      _crypto.zeroize(seed);
      _crypto.zeroize(wrappingKey);
    }
  }

  Future<void> clear() => _write({});

  Future<Uint8List> _prefixKey(String prefix, Uint8List seed) async {
    final input = utf8.encode(prefix);
    try {
      final mac = await cryptography.Hmac.sha256().calculateMac(
        input,
        secretKey: cryptography.SecretKey(seed),
      );
      return Uint8List.fromList(mac.bytes);
    } finally {
      _crypto.zeroize(input);
    }
  }
}
