import 'dart:convert';
import 'dart:typed_data';

/// 认证加密算法标识
enum AeadAlgorithm {
  xchacha20Poly1305('xchacha20-poly1305'),
  aes256Gcm('aes-256-gcm');

  const AeadAlgorithm(this.id);
  final String id;

  static AeadAlgorithm fromId(String id) {
    return AeadAlgorithm.values.firstWhere(
      (e) => e.id == id,
      orElse: () => throw SafeCodeCryptoException(
        CryptoErrorCode.unsupportedAlgorithm,
        '不支持的加密算法: $id',
      ),
    );
  }
}

enum CryptoErrorCode {
  invalidPassword,
  authenticationFailed,
  invalidKeyLength,
  weakKdfParams,
  unsupportedAlgorithm,
  invalidFormat,
}

class SafeCodeCryptoException implements Exception {
  const SafeCodeCryptoException(this.code, this.message);

  final CryptoErrorCode code;
  final String message;

  @override
  String toString() => 'SafeCodeCryptoException(${code.name}): $message';
}

/// Argon2id 密钥派生参数
class KdfParams {
  const KdfParams({
    required this.memoryKiB,
    required this.iterations,
    required this.parallelism,
    required this.salt,
  });

  /// 推荐移动/桌面通用生产参数：64 MiB, 3 iterations, 4 lanes
  static const int recommendedMemoryKiB = 65536;
  static const int recommendedIterations = 3;
  static const int recommendedParallelism = 4;

  /// 生产环境最低安全下限（防恶意服务端降级攻击，参考 OWASP：m=19 MiB, t=2）
  static const int minProductionMemoryKiB = 19456;
  static const int minProductionIterations = 2;

  final int memoryKiB;
  final int iterations;
  final int parallelism;
  final Uint8List salt;

  Map<String, dynamic> toJson() => {
        'algo': 'argon2id',
        'memoryKiB': memoryKiB,
        'iterations': iterations,
        'parallelism': parallelism,
        'salt': base64Encode(salt),
      };

  factory KdfParams.fromJson(Map<String, dynamic> json) {
    final algo = json['algo'] as String?;
    if (algo != 'argon2id') {
      throw SafeCodeCryptoException(
        CryptoErrorCode.unsupportedAlgorithm,
        '不支持的 KDF 算法: $algo',
      );
    }
    final encodedSalt = json['salt'] as String;
    if (encodedSalt.length > 88) {
      throw const FormatException('Argon2id 盐长度超出支持范围');
    }
    return KdfParams(
      memoryKiB: json['memoryKiB'] as int,
      iterations: json['iterations'] as int,
      parallelism: json['parallelism'] as int,
      salt: Uint8List.fromList(base64Decode(encodedSalt)),
    );
  }
}

/// 认证加密密文容器（Nonce + Ciphertext + Auth Tag）
class EncryptedBox {
  const EncryptedBox({
    required this.algorithm,
    required this.nonce,
    required this.ciphertext,
    required this.mac,
    this.version = 1,
  });

  final int version;
  final AeadAlgorithm algorithm;
  final Uint8List nonce;
  final Uint8List ciphertext;
  final Uint8List mac;

  Map<String, dynamic> toJson() => {
        'v': version,
        'alg': algorithm.id,
        'n': base64Encode(nonce),
        'c': base64Encode(ciphertext),
        't': base64Encode(mac),
      };

  String toEncodedString() => jsonEncode(toJson());

  factory EncryptedBox.fromJson(Map<String, dynamic> json) {
    try {
      return EncryptedBox(
        version: (json['v'] as int?) ?? 1,
        algorithm: AeadAlgorithm.fromId(json['alg'] as String),
        nonce: Uint8List.fromList(base64Decode(json['n'] as String)),
        ciphertext: Uint8List.fromList(base64Decode(json['c'] as String)),
        mac: Uint8List.fromList(base64Decode(json['t'] as String)),
      );
    } catch (e) {
      throw SafeCodeCryptoException(
        CryptoErrorCode.invalidFormat,
        '密文格式损坏: $e',
      );
    }
  }

  factory EncryptedBox.fromEncodedString(String encoded) {
    final decoded = jsonDecode(encoded);
    if (decoded is! Map<String, dynamic>) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidFormat,
        '密文 JSON 结构无效',
      );
    }
    return EncryptedBox.fromJson(decoded);
  }
}

/// 密钥分离结果：AuthKey 仅用于未来服务端认证，MEK 仅用于本地解封 UserKey
class MasterKeyMaterial {
  MasterKeyMaterial({
    required this.authKey,
    required this.masterEncryptionKey,
  });

  final Uint8List authKey;
  final Uint8List masterEncryptionKey;

  bool _disposed = false;
  bool get isDisposed => _disposed;

  /// 使用完毕后主动覆写敏感内存
  void zeroize() {
    if (_disposed) return;
    authKey.fillRange(0, authKey.length, 0);
    masterEncryptionKey.fillRange(0, masterEncryptionKey.length, 0);
    _disposed = true;
  }
}
