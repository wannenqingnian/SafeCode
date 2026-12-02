import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as crypto;

import 'rust_argon2_ffi.dart';

enum TotpAlgorithm { sha1, sha256, sha512 }

class TotpConfig {
  const TotpConfig({
    required this.secretBase32,
    this.issuer,
    this.accountName,
    this.digits = 6,
    this.period = 30,
    this.algorithm = TotpAlgorithm.sha1,
  });

  final String secretBase32;
  final String? issuer;
  final String? accountName;
  final int digits;
  final int period;
  final TotpAlgorithm algorithm;

  /// 解析标准 otpauth://totp/... URI 或纯 Base32 密钥
  static TotpConfig? tryParse(String input) {
    final trimmed = input.trim();
    if (trimmed.isEmpty) return null;

    if (TotpEngine._rustAvailable) {
      try {
        final parsed = RustVaultCrypto.open().totpParseUri(trimmed);
        if (parsed == null) return null;
        return TotpConfig(
          secretBase32: parsed['secretBase32'] as String,
          issuer: parsed['issuer'] as String?,
          accountName: parsed['accountName'] as String?,
          digits: parsed['digits'] as int,
          period: parsed['period'] as int,
          algorithm: switch (parsed['algorithm']) {
            'SHA256' => TotpAlgorithm.sha256,
            'SHA512' => TotpAlgorithm.sha512,
            _ => TotpAlgorithm.sha1,
          },
        );
      } on FormatException {
        return null;
      } catch (_) {
        // An unavailable or older native library falls back to the Dart parser.
      }
    }

    if (trimmed.toLowerCase().startsWith('otpauth://')) {
      final uri = Uri.tryParse(trimmed);
      if (uri == null || uri.host.toLowerCase() != 'totp') return null;
      final secret = uri.queryParameters['secret'];
      if (secret == null || secret.trim().isEmpty) return null;

      final label = Uri.decodeComponent(uri.path.replaceFirst('/', ''));
      String? issuer = uri.queryParameters['issuer'];
      String? accountName = label;
      if (label.contains(':')) {
        final parts = label.split(':');
        issuer ??= parts.first.trim();
        accountName = parts.sublist(1).join(':').trim();
      }

      final digits = int.tryParse(uri.queryParameters['digits'] ?? '') ?? 6;
      final period = int.tryParse(uri.queryParameters['period'] ?? '') ?? 30;
      final algoRaw = (uri.queryParameters['algorithm'] ?? 'SHA1')
          .toUpperCase();
      final algorithm = switch (algoRaw) {
        'SHA256' => TotpAlgorithm.sha256,
        'SHA512' => TotpAlgorithm.sha512,
        _ => TotpAlgorithm.sha1,
      };

      return TotpConfig(
        secretBase32: secret.trim(),
        issuer: issuer,
        accountName: accountName,
        digits: digits.clamp(6, 8),
        period: period > 0 ? period : 30,
        algorithm: algorithm,
      );
    }

    // 纯 Base32 密钥
    final normalized = trimmed.toUpperCase().replaceAll(RegExp(r'[\s\-=]'), '');
    if (!RegExp(r'^[A-Z2-7]{8,}$').hasMatch(normalized)) return null;
    return TotpConfig(secretBase32: normalized);
  }
}

/// RFC 6238 TOTP 双因素认证码生成器
class TotpEngine {
  static const _base32Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

  /// Rust 原生库可用时优先使用原生实现，无原生库时回退到纯 Dart。
  static bool get _rustAvailable =>
      const bool.fromEnvironment('SAFECODE_RUST_BETA') &&
      RustArgon2Ffi.isAvailable;

  static Uint8List decodeBase32(String input) {
    if (_rustAvailable) {
      return RustVaultCrypto.open().totpDecodeBase32(input);
    }
    final cleaned = input.toUpperCase().replaceAll(RegExp(r'[\s\-=]'), '');
    final out = <int>[];
    var buffer = 0;
    var bitsLeft = 0;

    for (var i = 0; i < cleaned.length; i++) {
      final value = _base32Alphabet.indexOf(cleaned[i]);
      if (value < 0) {
        throw FormatException('无效的 Base32 字符: ${cleaned[i]}');
      }
      buffer = (buffer << 5) | value;
      bitsLeft += 5;
      if (bitsLeft >= 8) {
        bitsLeft -= 8;
        out.add((buffer >> bitsLeft) & 0xFF);
      }
    }
    return Uint8List.fromList(out);
  }

  static Future<String> generateCode(TotpConfig config, {DateTime? now}) async {
    final timestampSec =
        (now ?? DateTime.now().toUtc()).millisecondsSinceEpoch ~/ 1000;
    final counter = timestampSec ~/ config.period;

    if (_rustAvailable) {
      final algorithmId = switch (config.algorithm) {
        TotpAlgorithm.sha1 => 1,
        TotpAlgorithm.sha256 => 2,
        TotpAlgorithm.sha512 => 3,
      };
      return RustVaultCrypto.open().totpCode(
        algorithmId: algorithmId,
        secret: decodeBase32(config.secretBase32),
        counter: counter,
        digits: config.digits,
      );
    }

    final counterBytes = Uint8List(8);
    var value = counter;
    for (var i = 7; i >= 0; i--) {
      counterBytes[i] = value & 0xFF;
      value >>= 8;
    }

    final keyBytes = decodeBase32(config.secretBase32);
    final hmac = switch (config.algorithm) {
      TotpAlgorithm.sha1 => crypto.Hmac.sha1(),
      TotpAlgorithm.sha256 => crypto.Hmac.sha256(),
      TotpAlgorithm.sha512 => crypto.Hmac.sha512(),
    };

    final mac = await hmac.calculateMac(
      counterBytes,
      secretKey: crypto.SecretKey(keyBytes),
    );
    final hash = mac.bytes;
    final offset = hash.last & 0x0F;
    final binary =
        ((hash[offset] & 0x7F) << 24) |
        ((hash[offset + 1] & 0xFF) << 16) |
        ((hash[offset + 2] & 0xFF) << 8) |
        (hash[offset + 3] & 0xFF);

    final mod = pow(10, config.digits).toInt();
    final otp = binary % mod;
    return otp.toString().padLeft(config.digits, '0');
  }

  static int remainingSeconds(TotpConfig config, {DateTime? now}) {
    final timestampSec =
        (now ?? DateTime.now().toUtc()).millisecondsSinceEpoch ~/ 1000;
    return config.period - (timestampSec % config.period);
  }
}
