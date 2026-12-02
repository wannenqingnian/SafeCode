import 'dart:convert';
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as crypto;

import 'crypto_models.dart';
import 'rust_argon2_ffi.dart';

/// 用户长期身份密钥对（X25519 用于共享加密，Ed25519 用于签名）。
/// 注册时生成，为后续共享保险库预留，避免以后迁移密钥结构。
class IdentityKeyPair {
  IdentityKeyPair({
    required this.x25519PrivateKey,
    required this.x25519PublicKey,
    required this.ed25519Seed,
    required this.ed25519PublicKey,
  });

  final Uint8List x25519PrivateKey;
  final Uint8List x25519PublicKey;
  final Uint8List ed25519Seed;
  final Uint8List ed25519PublicKey;

  void zeroize() {
    x25519PrivateKey.fillRange(0, x25519PrivateKey.length, 0);
    ed25519Seed.fillRange(0, ed25519Seed.length, 0);
  }
}

/// 核心密码学引擎抽象接口。
/// [DartCryptoEngine] 在 Rust 测试版中调用原生核心。
abstract class CryptoEngine {
  Uint8List generateRandomBytes(int length);

  /// 两密钥派生（2SKD）：主密码 + 可选 128-bit Secret Key。
  /// [secretKey] 为 null 表示未启用 Secret Key（本地阶段默认）。
  Future<MasterKeyMaterial> deriveMasterKeyMaterial({
    required String masterPassword,
    required KdfParams params,
    Uint8List? secretKey,
    String accountId = '',
    bool enforceMinParams = true,
  });

  Future<Uint8List> deriveRecoveryEncryptionKey(Uint8List recoveryKeyBytes);

  Future<Uint8List> deriveAutoBackupKey(Uint8List key, {bool legacy = false});

  Future<Uint8List> deriveLegacyCloudSyncKey(Uint8List userKey);

  Future<EncryptedBox> encrypt({
    required Uint8List plaintext,
    required Uint8List key,
    Uint8List? aad,
    AeadAlgorithm algorithm = AeadAlgorithm.xchacha20Poly1305,
  });

  Future<Uint8List> decrypt({
    required EncryptedBox box,
    required Uint8List key,
    Uint8List? aad,
  });

  Future<EncryptedBox> wrapKey({
    required Uint8List targetKey,
    required Uint8List wrappingKey,
    Uint8List? aad,
  });

  Future<Uint8List> unwrapKey({
    required EncryptedBox wrappedKey,
    required Uint8List wrappingKey,
    Uint8List? aad,
  });

  Future<IdentityKeyPair> generateIdentityKeyPair();

  Future<Uint8List> ed25519Sign({
    required Uint8List seed,
    required Uint8List message,
  });

  Future<bool> ed25519Verify({
    required Uint8List publicKey,
    required Uint8List message,
    required Uint8List signature,
  });

  Future<Uint8List> sha256(Uint8List data);

  Future<Uint8List> hmacSha256(Uint8List key, Uint8List message);

  String formatRecoveryKey(Uint8List raw32Bytes);
  Uint8List parseRecoveryKey(String formatted);

  void zeroize(List<int> bytes);
}

class DartCryptoEngine implements CryptoEngine {
  DartCryptoEngine({Random? secureRandom, this._rustVault})
    : _randomOverride = secureRandom;

  factory DartCryptoEngine.appDefault() => DartCryptoEngine(
    rustVault: const bool.fromEnvironment('SAFECODE_RUST_BETA')
        ? RustVaultCrypto.open()
        : null,
  );

  final RustVaultCrypto? _rustVault;

  RustVaultCrypto? get nativeCore => _rustVault;

  final Random? _randomOverride;
  late final Random _random = _randomOverride ?? Random.secure();

  static const secretKeyLength = 16;
  static const _skInfo = 'safecode-v2-sk';
  static const _masterInfo = 'safecode-v2-master';
  static const _authInfo = 'safecode-v2-auth';
  static const _mekInfo = 'safecode-v2-mek';
  static const _recoveryInfo = 'safecode-v2-recovery';

  static final _xchacha = crypto.Xchacha20.poly1305Aead();
  static final _aesGcm = crypto.AesGcm.with256bits();
  static final _hkdf = crypto.Hkdf(
    hmac: crypto.Hmac.sha256(),
    outputLength: 32,
  );
  static final _ed25519 = crypto.Ed25519();

  @override
  Uint8List generateRandomBytes(int length) {
    RangeError.checkNotNegative(length, 'length');
    if (_randomOverride == null && _rustVault != null && length != 0) {
      return _rustVault.randomBytes(length);
    }
    final out = Uint8List(length);
    for (var i = 0; i < length; i++) {
      out[i] = _random.nextInt(256);
    }
    return out;
  }

  @override
  Future<MasterKeyMaterial> deriveMasterKeyMaterial({
    required String masterPassword,
    required KdfParams params,
    Uint8List? secretKey,
    String accountId = '',
    bool enforceMinParams = true,
  }) async {
    if (params.memoryKiB > 256 * 1024 ||
        params.iterations < 1 ||
        params.iterations > 10 ||
        params.parallelism < 1 ||
        params.parallelism > 8 ||
        params.memoryKiB < 8 * params.parallelism ||
        params.salt.length < 8 ||
        params.salt.length > 64) {
      throw const FormatException('Argon2id 参数超出支持范围');
    }
    if (enforceMinParams &&
        (params.memoryKiB < KdfParams.minProductionMemoryKiB ||
            params.iterations < KdfParams.minProductionIterations ||
            params.salt.length < 16)) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.weakKdfParams,
        'Argon2id 参数低于安全下限',
      );
    }
    if (secretKey != null && secretKey.length != secretKeyLength) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidKeyLength,
        'Secret Key 必须为 16 字节',
      );
    }

    final passwordBytes = Uint8List.fromList(utf8.encode(masterPassword));
    Uint8List? kPw;
    Uint8List? kSk;
    Uint8List? combined;
    Uint8List? kMaster;
    try {
      if (_rustVault != null) {
        final nativePassword = Uint8List.fromList(passwordBytes);
        final nativeSalt = Uint8List.fromList(params.salt);
        final nativeSecret = secretKey == null
            ? Uint8List(0)
            : Uint8List.fromList(secretKey);
        final nativeAccount = Uint8List.fromList(utf8.encode(accountId));
        final native = await Isolate.run(() {
          try {
            return RustMasterKeyFfi.tryDerive(
              password: nativePassword,
              salt: nativeSalt,
              secretKey: nativeSecret,
              accountId: nativeAccount,
              memoryKiB: params.memoryKiB,
              iterations: params.iterations,
              parallelism: params.parallelism,
              enforceMinimum: enforceMinParams,
            );
          } finally {
            nativePassword.fillRange(0, nativePassword.length, 0);
            nativeSalt.fillRange(0, nativeSalt.length, 0);
            nativeSecret.fillRange(0, nativeSecret.length, 0);
            nativeAccount.fillRange(0, nativeAccount.length, 0);
          }
        });
        if (native != null) {
          if (native.status == 2) {
            throw const SafeCodeCryptoException(
              CryptoErrorCode.weakKdfParams,
              'Argon2id 参数低于安全下限',
            );
          }
          if (native.status != 0 || native.keys == null) {
            throw const SafeCodeCryptoException(
              CryptoErrorCode.invalidFormat,
              'Rust 主密钥派生参数无效',
            );
          }
          final keys = native.keys!;
          try {
            return MasterKeyMaterial(
              authKey: Uint8List.fromList(keys.sublist(0, 32)),
              masterEncryptionKey: Uint8List.fromList(keys.sublist(32, 64)),
            );
          } finally {
            zeroize(keys);
          }
        }
      }

      // Argon2id 在后台 Isolate 中执行，避免阻塞 UI 线程
      kPw = await _argon2idInBackground(passwordBytes, params);
      kSk = secretKey == null
          ? Uint8List(32)
          : await _hkdfBytes(
              secretKey,
              salt: utf8.encode(accountId),
              info: _skInfo,
            );
      combined = Uint8List(32);
      for (var i = 0; i < 32; i++) {
        combined[i] = kPw[i] ^ kSk[i];
      }
      kMaster = await _hkdfBytes(combined, info: _masterInfo);

      return MasterKeyMaterial(
        authKey: await _hkdfBytes(kMaster, info: _authInfo),
        masterEncryptionKey: await _hkdfBytes(kMaster, info: _mekInfo),
      );
    } finally {
      zeroize(passwordBytes);
      for (final b in [kPw, kSk, combined, kMaster]) {
        if (b != null) zeroize(b);
      }
    }
  }

  static Future<Uint8List> _argon2idInBackground(
    Uint8List password,
    KdfParams params,
  ) {
    final pw = Uint8List.fromList(password);
    final salt = Uint8List.fromList(params.salt);
    final memory = params.memoryKiB;
    final iterations = params.iterations;
    final parallelism = params.parallelism;
    return Isolate.run(() async {
      try {
        final nativeOut = RustArgon2Ffi.tryDerive(
          passwordBytes: pw,
          salt: salt,
          memoryKiB: memory,
          iterations: iterations,
          parallelism: parallelism,
          outLen: 32,
        );
        if (nativeOut != null) {
          return nativeOut;
        }
        final argon2id = crypto.Argon2id(
          memory: memory,
          iterations: iterations,
          parallelism: parallelism,
          hashLength: 32,
        );
        final key = await argon2id.deriveKey(
          secretKey: crypto.SecretKey(pw),
          nonce: salt,
        );
        return Uint8List.fromList(await key.extractBytes());
      } finally {
        pw.fillRange(0, pw.length, 0);
      }
    });
  }

  Future<Uint8List> _hkdfBytes(
    Uint8List ikm, {
    List<int> salt = const [],
    required String info,
  }) async {
    final rust = _rustVault;
    if (rust != null) {
      return rust.hkdf(
        ikm,
        Uint8List.fromList(salt),
        Uint8List.fromList(utf8.encode(info)),
      );
    }
    final derived = await _hkdf.deriveKey(
      secretKey: crypto.SecretKey(ikm),
      nonce: salt,
      info: utf8.encode(info),
    );
    return Uint8List.fromList(await derived.extractBytes());
  }

  @override
  Future<Uint8List> deriveAutoBackupKey(Uint8List key, {bool legacy = false}) =>
      _hkdfBytes(
        key,
        salt: utf8.encode('safecode:autobackup-salt:v1'),
        info: legacy
            ? 'safecode:autobackup-key:v1'
            : 'safecode:autobackup-key:v2',
      );

  @override
  Future<Uint8List> hmacSha256(Uint8List key, Uint8List message) async {
    final rust = _rustVault;
    if (rust != null) return rust.hmacSha256(key, message);
    final mac = await crypto.Hmac.sha256().calculateMac(
      message,
      secretKey: crypto.SecretKey(key),
    );
    return Uint8List.fromList(mac.bytes);
  }

  @override
  Future<Uint8List> deriveLegacyCloudSyncKey(Uint8List userKey) => _hkdfBytes(
    userKey,
    salt: utf8.encode('safecode:cloud-sync-salt:v1'),
    info: 'safecode:cloud-sync-key:v1',
  );

  @override
  Future<Uint8List> deriveRecoveryEncryptionKey(
    Uint8List recoveryKeyBytes,
  ) async {
    if (recoveryKeyBytes.length != 32) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidKeyLength,
        '恢复密钥必须为 32 字节',
      );
    }
    return _hkdfBytes(recoveryKeyBytes, info: _recoveryInfo);
  }

  @override
  Future<EncryptedBox> encrypt({
    required Uint8List plaintext,
    required Uint8List key,
    Uint8List? aad,
    AeadAlgorithm algorithm = AeadAlgorithm.xchacha20Poly1305,
  }) async {
    _assertKeyLength(key);
    final nonceLength = algorithm == AeadAlgorithm.xchacha20Poly1305 ? 24 : 12;
    final nonce = generateRandomBytes(nonceLength);
    final rust = _rustVault;
    if (rust != null) {
      final result = rust.aead(
        algorithm: algorithm,
        key: key,
        nonce: nonce,
        aad: aad ?? Uint8List(0),
        data: plaintext,
      );
      return EncryptedBox(
        algorithm: algorithm,
        nonce: nonce,
        ciphertext: result.data,
        mac: result.tag!,
      );
    }

    final cipher = _cipherFor(algorithm);
    final secretBox = await cipher.encrypt(
      plaintext,
      secretKey: crypto.SecretKey(key),
      nonce: nonce,
      aad: aad ?? const [],
    );

    return EncryptedBox(
      algorithm: algorithm,
      nonce: Uint8List.fromList(secretBox.nonce),
      ciphertext: Uint8List.fromList(secretBox.cipherText),
      mac: Uint8List.fromList(secretBox.mac.bytes),
    );
  }

  @override
  Future<Uint8List> decrypt({
    required EncryptedBox box,
    required Uint8List key,
    Uint8List? aad,
  }) async {
    _assertKeyLength(key);
    final rust = _rustVault;
    if (rust != null) {
      return rust
          .aead(
            algorithm: box.algorithm,
            key: key,
            nonce: box.nonce,
            aad: aad ?? Uint8List(0),
            data: box.ciphertext,
            tag: box.mac,
          )
          .data;
    }
    final cipher = _cipherFor(box.algorithm);
    final secretBox = crypto.SecretBox(
      box.ciphertext,
      nonce: box.nonce,
      mac: crypto.Mac(box.mac),
    );
    try {
      final plaintext = await cipher.decrypt(
        secretBox,
        secretKey: crypto.SecretKey(key),
        aad: aad ?? const [],
      );
      return Uint8List.fromList(plaintext);
    } on crypto.SecretBoxAuthenticationError {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.authenticationFailed,
        '密文认证失败：密钥错误、AAD 不匹配或数据已被篡改',
      );
    }
  }

  @override
  Future<EncryptedBox> wrapKey({
    required Uint8List targetKey,
    required Uint8List wrappingKey,
    Uint8List? aad,
  }) {
    _assertKeyLength(targetKey);
    return encrypt(plaintext: targetKey, key: wrappingKey, aad: aad);
  }

  @override
  Future<Uint8List> unwrapKey({
    required EncryptedBox wrappedKey,
    required Uint8List wrappingKey,
    Uint8List? aad,
  }) async {
    final unwrapped = await decrypt(
      box: wrappedKey,
      key: wrappingKey,
      aad: aad,
    );
    _assertKeyLength(unwrapped);
    return unwrapped;
  }

  @override
  Future<IdentityKeyPair> generateIdentityKeyPair() async {
    final rust = _rustVault;
    if (rust != null) {
      final xSeed = generateRandomBytes(32);
      final edSeed = generateRandomBytes(32);
      try {
        final edPublic = rust.ed25519Public(edSeed);
        final xPair = rust.x25519Keypair(xSeed);
        return IdentityKeyPair(
          x25519PrivateKey: xPair.privateKey,
          x25519PublicKey: xPair.publicKey,
          ed25519Seed: edSeed,
          ed25519PublicKey: edPublic,
        );
      } catch (_) {
        zeroize(edSeed);
        rethrow;
      } finally {
        zeroize(xSeed);
      }
    }
    final xKeyPair = await crypto.X25519().newKeyPair();
    final edKeyPair = await _ed25519.newKeyPair();
    return IdentityKeyPair(
      x25519PrivateKey: Uint8List.fromList(
        await xKeyPair.extractPrivateKeyBytes(),
      ),
      x25519PublicKey: Uint8List.fromList(
        (await xKeyPair.extractPublicKey()).bytes,
      ),
      ed25519Seed: Uint8List.fromList(await edKeyPair.extractPrivateKeyBytes()),
      ed25519PublicKey: Uint8List.fromList(
        (await edKeyPair.extractPublicKey()).bytes,
      ),
    );
  }

  @override
  Future<Uint8List> ed25519Sign({
    required Uint8List seed,
    required Uint8List message,
  }) async {
    final rust = _rustVault;
    if (rust != null) {
      crypto.KeyPairType.ed25519.checkPrivateKeyBytesFormat(seed);
      return rust.ed25519Sign(seed, message);
    }
    final keyPair = await _ed25519.newKeyPairFromSeed(seed);
    final signature = await _ed25519.sign(message, keyPair: keyPair);
    return Uint8List.fromList(signature.bytes);
  }

  @override
  Future<bool> ed25519Verify({
    required Uint8List publicKey,
    required Uint8List message,
    required Uint8List signature,
  }) async {
    final rust = _rustVault;
    if (rust != null) return rust.ed25519Verify(publicKey, message, signature);
    return _ed25519.verify(
      message,
      signature: crypto.Signature(
        signature,
        publicKey: crypto.SimplePublicKey(
          publicKey,
          type: crypto.KeyPairType.ed25519,
        ),
      ),
    );
  }

  @override
  Future<Uint8List> sha256(Uint8List data) async {
    final rust = _rustVault;
    if (rust != null) return rust.sha256(data);
    final digest = await crypto.Sha256().hash(data);
    return Uint8List.fromList(digest.bytes);
  }

  static const _base32Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

  @override
  String formatRecoveryKey(Uint8List raw32Bytes) {
    _assertKeyLength(raw32Bytes);
    final rust = _rustVault;
    if (rust != null) {
      final result = rust.recoveryKey(input: raw32Bytes, format: true);
      if (result.status != 0 || result.bytes == null) {
        throw const SafeCodeCryptoException(
          CryptoErrorCode.invalidKeyLength,
          '恢复码长度无效',
        );
      }
      final bytes = result.bytes!;
      try {
        return utf8.decode(bytes);
      } finally {
        bytes.fillRange(0, bytes.length, 0);
      }
    }
    final sb = StringBuffer();
    var buffer = 0;
    var bitsLeft = 0;
    for (final byte in raw32Bytes) {
      buffer = ((buffer << 8) | byte) & 0xFFFF;
      bitsLeft += 8;
      while (bitsLeft >= 5) {
        bitsLeft -= 5;
        sb.write(_base32Alphabet[(buffer >> bitsLeft) & 0x1F]);
      }
    }
    if (bitsLeft > 0) {
      sb.write(_base32Alphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
    }
    final raw = sb.toString();
    final chunks = <String>[];
    for (var i = 0; i < raw.length; i += 4) {
      chunks.add(raw.substring(i, min(i + 4, raw.length)));
    }
    return chunks.join('-');
  }

  @override
  Uint8List parseRecoveryKey(String formatted) {
    final rust = _rustVault;
    if (rust != null) {
      final input = Uint8List.fromList(utf8.encode(formatted));
      try {
        final result = rust.recoveryKey(input: input, format: false);
        if (result.status == 1) {
          throw const SafeCodeCryptoException(
            CryptoErrorCode.invalidFormat,
            '恢复码包含非法字符',
          );
        }
        if (result.status == 2) {
          throw const SafeCodeCryptoException(
            CryptoErrorCode.invalidKeyLength,
            '恢复码长度无效',
          );
        }
        if (result.status != 0 || result.bytes == null) {
          throw const SafeCodeCryptoException(
            CryptoErrorCode.invalidFormat,
            '恢复码格式无效',
          );
        }
        return result.bytes!;
      } finally {
        input.fillRange(0, input.length, 0);
      }
    }
    final cleaned = formatted.toUpperCase().replaceAll(RegExp(r'[\s\-]'), '');
    final out = <int>[];
    var buffer = 0;
    var bitsLeft = 0;
    for (var i = 0; i < cleaned.length; i++) {
      final idx = _base32Alphabet.indexOf(cleaned[i]);
      if (idx < 0) {
        throw const SafeCodeCryptoException(
          CryptoErrorCode.invalidFormat,
          '恢复码包含非法字符',
        );
      }
      buffer = ((buffer << 5) | idx) & 0xFFFF;
      bitsLeft += 5;
      if (bitsLeft >= 8) {
        bitsLeft -= 8;
        out.add((buffer >> bitsLeft) & 0xFF);
      }
    }
    final result = Uint8List.fromList(out);
    if (result.length != 32) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.invalidKeyLength,
        '恢复码长度无效',
      );
    }
    return result;
  }

  @override
  void zeroize(List<int> bytes) {
    for (var i = 0; i < bytes.length; i++) {
      bytes[i] = 0;
    }
  }

  crypto.Cipher _cipherFor(AeadAlgorithm algorithm) {
    switch (algorithm) {
      case AeadAlgorithm.xchacha20Poly1305:
        return _xchacha;
      case AeadAlgorithm.aes256Gcm:
        return _aesGcm;
    }
  }

  void _assertKeyLength(Uint8List key) {
    if (key.length != 32) {
      throw SafeCodeCryptoException(
        CryptoErrorCode.invalidKeyLength,
        '密钥长度必须为 32 字节，当前为 ${key.length} 字节',
      );
    }
  }
}
