import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:typed_data';

import 'crypto_models.dart';

/// SafeCode v1.0.0 起，Rust 原生核心是默认实现。
///
/// 之前的 `SAFECODE_RUST_BETA` 开关把 Rust 实现作为可选测试版；
/// 现在默认启用 Rust，若需要回退到纯 Dart 实现可显式传入
/// `--dart-define=SAFECODE_RUST_BETA=false` 构建。
const bool safecodeRustEnabled = bool.fromEnvironment(
  'SAFECODE_RUST_BETA',
  defaultValue: true,
);

typedef _NativeArgon2Derive = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8> passwordPtr,
  ffi.IntPtr passwordLen,
  ffi.Pointer<ffi.Uint8> saltPtr,
  ffi.IntPtr saltLen,
  ffi.Uint32 memoryKiB,
  ffi.Uint32 iterations,
  ffi.Uint32 parallelism,
  ffi.Pointer<ffi.Uint8> outPtr,
  ffi.IntPtr outLen,
);

typedef _DartArgon2Derive = int Function(
  ffi.Pointer<ffi.Uint8> passwordPtr,
  int passwordLen,
  ffi.Pointer<ffi.Uint8> saltPtr,
  int saltLen,
  int memoryKiB,
  int iterations,
  int parallelism,
  ffi.Pointer<ffi.Uint8> outPtr,
  int outLen,
);

typedef _NativeDeriveMasterKey = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8> passwordPtr,
  ffi.IntPtr passwordLen,
  ffi.Pointer<ffi.Uint8> saltPtr,
  ffi.IntPtr saltLen,
  ffi.Pointer<ffi.Uint8> secretKeyPtr,
  ffi.IntPtr secretKeyLen,
  ffi.Pointer<ffi.Uint8> accountIdPtr,
  ffi.IntPtr accountIdLen,
  ffi.Uint32 memoryKiB,
  ffi.Uint32 iterations,
  ffi.Uint32 parallelism,
  ffi.Uint32 enforceMinimum,
  ffi.Pointer<ffi.Uint8> outPtr,
  ffi.IntPtr outLen,
);

typedef _DartDeriveMasterKey = int Function(
  ffi.Pointer<ffi.Uint8> passwordPtr,
  int passwordLen,
  ffi.Pointer<ffi.Uint8> saltPtr,
  int saltLen,
  ffi.Pointer<ffi.Uint8> secretKeyPtr,
  int secretKeyLen,
  ffi.Pointer<ffi.Uint8> accountIdPtr,
  int accountIdLen,
  int memoryKiB,
  int iterations,
  int parallelism,
  int enforceMinimum,
  ffi.Pointer<ffi.Uint8> outPtr,
  int outLen,
);

/// 原生 Rust Argon2id FFI 加速桥接（Android 加载 libsafecode_core.so）：
/// 将主密码派生耗时从纯 Dart ~6 秒优化至原生 Rust ~0.3 秒；在无原生库环境自动平滑回退纯 Dart。
class RustArgon2Ffi {
  static ffi.DynamicLibrary? _lib;
  static bool _loadAttempted = false;
  static _DartArgon2Derive? _deriveFn;

  /// 原生 Rust 核心是否可用。
  static bool get isAvailable => _tryLoad() != null;

  static ffi.DynamicLibrary? _tryLoad() {
    if (_loadAttempted) return _lib;
    _loadAttempted = true;
    try {
      // Tests and tooling can point at an explicit build output instead of
      // relying on the process PATH search.
      final override = Platform.environment['SAFECODE_RUST_TEST_LIBRARY'];
      if (override != null && override.isNotEmpty) {
        _lib = ffi.DynamicLibrary.open(override);
      } else if (Platform.isAndroid || Platform.isLinux) {
        _lib = ffi.DynamicLibrary.open('libsafecode_core.so');
      } else if (Platform.isWindows) {
        _lib = ffi.DynamicLibrary.open('safecode_core.dll');
      } else if (Platform.isMacOS || Platform.isIOS) {
        _lib = ffi.DynamicLibrary.process();
      }
      if (_lib != null) {
        _deriveFn = _lib!
            .lookupFunction<_NativeArgon2Derive, _DartArgon2Derive>(
              'safecode_argon2id_derive',
            );
      }
    } catch (_) {
      _lib = null;
      _deriveFn = null;
    }
    return _lib;
  }

  /// 尝试使用原生 Rust 派生 Argon2id 密钥；若当前平台未加载原生库则返回 null（交由纯 Dart 回退）。
  static Uint8List? tryDerive({
    required Uint8List passwordBytes,
    required Uint8List salt,
    required int memoryKiB,
    required int iterations,
    required int parallelism,
    int outLen = 32,
  }) {
    _tryLoad();
    final fn = _deriveFn;
    if (fn == null) return null;

    // 使用零外部依赖的 malloc/free 分配非托管内存（libc/msvcrt 进程内置）
    final alloc = _NativeHeap.instance;
    final pwPtr = alloc.allocate(
      passwordBytes.isEmpty ? 1 : passwordBytes.length,
    );
    final saltPtr = alloc.allocate(salt.length);
    final outPtr = alloc.allocate(outLen);
    try {
      if (passwordBytes.isNotEmpty) {
        pwPtr.asTypedList(passwordBytes.length).setAll(0, passwordBytes);
      }
      saltPtr.asTypedList(salt.length).setAll(0, salt);

      final rc = fn(
        pwPtr,
        passwordBytes.length,
        saltPtr,
        salt.length,
        memoryKiB,
        iterations,
        parallelism,
        outPtr,
        outLen,
      );
      if (rc != 0) return null;
      final out = Uint8List.fromList(outPtr.asTypedList(outLen));
      return out;
    } finally {
      if (passwordBytes.isNotEmpty) {
        pwPtr
            .asTypedList(passwordBytes.length)
            .fillRange(0, passwordBytes.length, 0);
      }
      outPtr.asTypedList(outLen).fillRange(0, outLen, 0);
      alloc.free(pwPtr);
      alloc.free(saltPtr);
      alloc.free(outPtr);
    }
  }
}

/// 原生 Rust 2SKD 主密钥派生桥接。
class RustMasterKeyFfi {
  static _DartDeriveMasterKey? _deriveFn;
  static bool _lookupAttempted = false;

  static ({int status, Uint8List? keys})? tryDerive({
    required Uint8List password,
    required Uint8List salt,
    required Uint8List secretKey,
    required Uint8List accountId,
    required int memoryKiB,
    required int iterations,
    required int parallelism,
    required bool enforceMinimum,
  }) {
    if (!_lookupAttempted) {
      _lookupAttempted = true;
      final library = RustArgon2Ffi._tryLoad();
      if (library != null) {
        try {
          _deriveFn = library
              .lookupFunction<_NativeDeriveMasterKey, _DartDeriveMasterKey>(
                'safecode_derive_master_key_v1',
              );
        } catch (_) {
          _deriveFn = null;
        }
      }
    }
    final derive = _deriveFn;
    if (derive == null) return null;

    const outLength = 64;
    final alloc = _NativeHeap.instance;
    final passwordPtr = alloc.allocate(password.isEmpty ? 1 : password.length);
    final saltPtr = alloc.allocate(salt.isEmpty ? 1 : salt.length);
    final secretKeyPtr = alloc.allocate(
      secretKey.isEmpty ? 1 : secretKey.length,
    );
    final accountIdPtr = alloc.allocate(
      accountId.isEmpty ? 1 : accountId.length,
    );
    final outPtr = alloc.allocate(outLength);
    try {
      if (password.isNotEmpty) {
        passwordPtr.asTypedList(password.length).setAll(0, password);
      }
      if (salt.isNotEmpty) {
        saltPtr.asTypedList(salt.length).setAll(0, salt);
      }
      if (secretKey.isNotEmpty) {
        secretKeyPtr.asTypedList(secretKey.length).setAll(0, secretKey);
      }
      if (accountId.isNotEmpty) {
        accountIdPtr.asTypedList(accountId.length).setAll(0, accountId);
      }

      final status = derive(
        passwordPtr,
        password.length,
        saltPtr,
        salt.length,
        secretKeyPtr,
        secretKey.length,
        accountIdPtr,
        accountId.length,
        memoryKiB,
        iterations,
        parallelism,
        enforceMinimum ? 1 : 0,
        outPtr,
        outLength,
      );
      return (
        status: status,
        keys: status == 0
            ? Uint8List.fromList(outPtr.asTypedList(outLength))
            : null,
      );
    } finally {
      if (password.isNotEmpty) {
        passwordPtr
            .asTypedList(password.length)
            .fillRange(0, password.length, 0);
      }
      if (salt.isNotEmpty) {
        saltPtr.asTypedList(salt.length).fillRange(0, salt.length, 0);
      }
      if (secretKey.isNotEmpty) {
        secretKeyPtr
            .asTypedList(secretKey.length)
            .fillRange(0, secretKey.length, 0);
      }
      if (accountId.isNotEmpty) {
        accountIdPtr
            .asTypedList(accountId.length)
            .fillRange(0, accountId.length, 0);
      }
      outPtr.asTypedList(outLength).fillRange(0, outLength, 0);
      alloc.free(passwordPtr);
      alloc.free(saltPtr);
      alloc.free(secretKeyPtr);
      alloc.free(accountIdPtr);
      alloc.free(outPtr);
    }
  }
}

typedef _MallocNative = ffi.Pointer<ffi.Uint8> Function(ffi.IntPtr size);
typedef _MallocDart = ffi.Pointer<ffi.Uint8> Function(int size);
typedef _FreeNative = ffi.Void Function(ffi.Pointer<ffi.Uint8> ptr);
typedef _FreeDart = void Function(ffi.Pointer<ffi.Uint8> ptr);

class _NativeHeap {
  _NativeHeap._() {
    final stdlib = Platform.isWindows
        ? ffi.DynamicLibrary.open('msvcrt.dll')
        : ffi.DynamicLibrary.process();
    _malloc = stdlib.lookupFunction<_MallocNative, _MallocDart>('malloc');
    _free = stdlib.lookupFunction<_FreeNative, _FreeDart>('free');
  }

  static final _NativeHeap instance = _NativeHeap._();
  late final _MallocDart _malloc;
  late final _FreeDart _free;

  ffi.Pointer<ffi.Uint8> allocate(int bytes) => _malloc(bytes);
  void free(ffi.Pointer<ffi.Uint8> ptr) => _free(ptr);
}

typedef _AeadNative = ffi.Int32 Function(
  ffi.Uint32,
  ffi.Uint32,
  ffi.Pointer<ffi.Uint8>,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
);
typedef _AeadDart = int Function(
  int,
  int,
  ffi.Pointer<ffi.Uint8>,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
);
typedef _HkdfNative = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
);
typedef _HkdfDart = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
);

typedef _BufferOperationNative = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _BufferOperationDart = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);

typedef _EncryptedBackupNative = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _EncryptedBackupDart = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _ReleaseSicNative = ffi.Void Function(ffi.Pointer<ffi.Uint8>, ffi.Size);
typedef _ReleaseSicDart = void Function(ffi.Pointer<ffi.Uint8>, int);

typedef _SealItemNative = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Uint32,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _SealItemDart = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  ffi.Pointer<ffi.Uint8>,
  int,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);

typedef _TotpNative = ffi.Int32 Function(
  ffi.Size,
  ffi.Uint32,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Uint64,
  ffi.Uint32,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _TotpDart = int Function(
  int,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  int,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);

typedef _HashNative = ffi.Int32 Function(
  ffi.Uint32,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _HashDart = int Function(
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);

typedef _RandomNative = ffi.Int32 Function(
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _RandomDart = int Function(
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);

/// Experimental native AEAD and HKDF. The caller keeps the existing box format.
class RustVaultCrypto {
  RustVaultCrypto(this._library)
    : _aead = _library.lookupFunction<_AeadNative, _AeadDart>(
        'safecode_aead_v1',
      ),
      _hkdf = _library.lookupFunction<_HkdfNative, _HkdfDart>(
        'safecode_hkdf_sha256_v1',
      );

  /// 打开 Rust 原生核心。原生库缺失时返回 null，调用方应回退到纯 Dart 实现。
  static RustVaultCrypto? tryOpen() {
    final library = RustArgon2Ffi._tryLoad();
    if (library == null) return null;
    return RustVaultCrypto(library);
  }

  factory RustVaultCrypto.open() {
    final crypto = tryOpen();
    if (crypto == null) {
      throw StateError(
        'SafeCode Rust core unavailable: the native library could not be loaded. '
        'Rebuild with the Rust core, or pass --dart-define=SAFECODE_RUST_BETA=false '
        'to fall back to the pure Dart implementation.',
      );
    }
    return crypto;
  }

  final ffi.DynamicLibrary _library;
  final _AeadDart _aead;
  final _HkdfDart _hkdf;

  static T _withBuffers<T>(
    List<Uint8List> inputs,
    T Function(List<ffi.Pointer<ffi.Uint8>>) run,
  ) {
    final heap = _NativeHeap.instance;
    final allocated = <(ffi.Pointer<ffi.Uint8>, int)>[];
    try {
      for (final input in inputs) {
        final size = input.isEmpty ? 1 : input.length;
        final pointer = heap.allocate(size);
        if (pointer == ffi.nullptr) {
          throw StateError('Native allocation failed');
        }
        allocated.add((pointer, size));
        if (input.isNotEmpty) {
          pointer.asTypedList(input.length).setAll(0, input);
        }
      }
      return run([for (final (p, _) in allocated) p]);
    } finally {
      for (final (p, length) in allocated.reversed) {
        p.asTypedList(length).fillRange(0, length, 0);
        heap.free(p);
      }
    }
  }

  Uint8List hkdf(Uint8List ikm, Uint8List salt, Uint8List info) {
    return _withBuffers([ikm, salt, info, Uint8List(32)], (p) {
      final rc = _hkdf(
        p[0],
        ikm.length,
        p[1],
        salt.length,
        p[2],
        info.length,
        p[3],
      );
      _check(rc);
      return Uint8List.fromList(p[3].asTypedList(32));
    });
  }

  ({Uint8List data, Uint8List? tag}) aead({
    required AeadAlgorithm algorithm,
    required Uint8List key,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List data,
    Uint8List? tag,
  }) {
    if (key.length != 32 || (tag != null && tag.length != 16)) {
      _check(-1);
    }
    final algorithmId = switch (algorithm) {
      AeadAlgorithm.xchacha20Poly1305 => 1,
      AeadAlgorithm.aes256Gcm => 2,
    };
    return _withBuffers([key, nonce, aad, data, tag ?? Uint8List(16)], (p) {
      final rc = _aead(
        algorithmId,
        tag == null ? 0 : 1,
        p[0],
        p[1],
        nonce.length,
        p[2],
        aad.length,
        p[3],
        data.length,
        p[4],
      );
      _check(rc);
      return (
        data: Uint8List.fromList(p[3].asTypedList(data.length)),
        tag: tag == null ? Uint8List.fromList(p[4].asTypedList(16)) : null,
      );
    });
  }

  ({int status, Uint8List? xml}) decryptSafeInCloud(
    Uint8List file,
    Uint8List password,
    int limit,
  ) {
    final result = _runBufferOperation(
      'safecode_decrypt_sic_v1',
      file,
      password,
      limit,
    );
    return (status: result.status, xml: result.bytes);
  }

  Map<String, dynamic> detectSafeInCloud(Uint8List file, String fileName) {
    final nameBytes = Uint8List.fromList(utf8.encode(fileName));
    try {
      final result = _runBufferOperation(
        'safecode_detect_sic_v1',
        file,
        nameBytes,
        0,
      );
      if (result.status != 0 || result.bytes == null) {
        throw const FormatException('SafeInCloud 文件头识别失败');
      }
      final output = result.bytes!;
      try {
        return jsonDecode(utf8.decode(output)) as Map<String, dynamic>;
      } finally {
        output.fillRange(0, output.length, 0);
      }
    } finally {
      nameBytes.fillRange(0, nameBytes.length, 0);
    }
  }

  String generateSecret(Object options, int operation) {
    final result = _runBufferOperation(
      'safecode_generate_secret_v1',
      utf8.encode(jsonEncode(options)),
      Uint8List(0),
      operation,
    );
    _check(result.status);
    final secret = result.bytes!;
    try {
      return utf8.decode(secret);
    } finally {
      secret.fillRange(0, secret.length, 0);
    }
  }

  ({int score, double entropyBits, int feedback}) evaluatePasswordStrength(
    String password,
  ) {
    final bytes = ByteData(password.length * 2);
    for (var i = 0; i < password.length; i++) {
      bytes.setUint16(i * 2, password.codeUnitAt(i), Endian.little);
    }
    final input = bytes.buffer.asUint8List();
    try {
      final result = _runBufferOperation(
        'safecode_generate_secret_v1',
        input,
        Uint8List(0),
        2,
      );
      _check(result.status);
      final data = jsonDecode(utf8.decode(result.bytes!)) as Map;
      return (
        score: data['score'] as int,
        entropyBits: (data['entropy_bits'] as num).toDouble(),
        feedback: data['feedback'] as int,
      );
    } finally {
      input.fillRange(0, input.length, 0);
    }
  }

  Uint8List sha256(Uint8List input) => _keyOperation(input, 0);

  Uint8List sha512(Uint8List input) => _keyOperation(input, 9);

  Map<String, dynamic> parseKdbxHeader(Uint8List headerPrefix) {
    final result = _runBufferOperation(
      'safecode_key_crypto_v1',
      headerPrefix,
      Uint8List(0),
      15,
    );
    if (result.status != 0) {
      throw const FormatException('KDBX 文件头无效、过大或版本不受支持');
    }
    return jsonDecode(utf8.decode(result.bytes!)) as Map<String, dynamic>;
  }

  Map<String, dynamic> importKdbx({
    required Uint8List fileBytes,
    required Uint8List password,
    required Uint8List keyFile,
  }) {
    final credentials = Uint8List(4 + password.length + keyFile.length);
    try {
      ByteData.sublistView(credentials)
          .setUint32(0, password.length, Endian.little);
      credentials.setRange(4, 4 + password.length, password);
      credentials.setRange(4 + password.length, credentials.length, keyFile);
      final result = _runBufferOperation(
        'safecode_import_kdbx_v1',
        fileBytes,
        credentials,
        0,
      );
      if (result.status != 0 || result.bytes == null) {
        throw FormatException(switch (result.status) {
          2 => '当前 .kdbx 版本或 KDF 尚不支持',
          3 => '主密码或密钥文件不正确',
          4 => 'KDBX 数据块 SHA-256 或 HMAC 校验失败',
          5 => '.kdbx 超过客户端安全上限',
          _ => 'KDBX 数据无效或已损坏',
        });
      }
      final output = result.bytes!;
      try {
        return jsonDecode(utf8.decode(output)) as Map<String, dynamic>;
      } finally {
        output.fillRange(0, output.length, 0);
      }
    } finally {
      credentials.fillRange(0, credentials.length, 0);
    }
  }

  Uint8List kdbxHashedBlocks(Uint8List data) =>
      _kdbxStreamOperation(data, Uint8List(0), 16);

  Uint8List kdbxHmacBlocks(Uint8List data, Uint8List hmacKeyBase) =>
      _kdbxStreamOperation(data, hmacKeyBase, 17);

  Uint8List kdbxGunzip(Uint8List data) =>
      _kdbxStreamOperation(data, Uint8List(0), 19);

  Uint8List _kdbxStreamOperation(
    Uint8List data,
    Uint8List second,
    int operation,
  ) {
    final result = _runBufferOperation(
      'safecode_key_crypto_v1',
      data,
      second,
      operation,
    );
    if (result.status == 0) return result.bytes!;
    final message = switch ((operation, result.status)) {
      (16, 2) => 'KDBX 3.1 数据块 SHA-256 校验失败',
      (17, 2) => 'KDBX 4.x 数据块 HMAC 校验失败',
      (_, 3) => 'KDBX 数据超过 64 MB 或单个附件超过 25 MB 安全上限',
      (19, _) => 'KDBX 压缩数据无效或解压失败',
      _ => 'KDBX 数据块格式无效、缺少终止块或包含尾部残留',
    };
    throw FormatException(message);
  }

  ({
    int streamId,
    Uint8List? streamKey,
    Map<int, Uint8List> binaries,
    String xmlText,
  })
  parseKdbxInnerHeader(Uint8List data) {
    final result = _runBufferOperation(
      'safecode_key_crypto_v1',
      data,
      Uint8List(0),
      18,
    );
    if (result.status != 0) {
      final message = result.status == 3
          ? 'KDBX 内部头数据超过 64 MB 或单个附件超过 25 MB 安全上限'
          : 'KDBX 内部头无效或受保护流不受支持';
      throw FormatException(message);
    }
    final header =
        jsonDecode(utf8.decode(result.bytes!)) as Map<String, dynamic>;
    final encodedKey = header['protectedStreamKey'] as String?;
    final binaries = <int, Uint8List>{};
    for (final item
        in (header['binaries'] as List).cast<Map<String, dynamic>>()) {
      final start = item['start'] as int;
      final length = item['len'] as int;
      binaries[item['index'] as int] = Uint8List.sublistView(
        data,
        start,
        start + length,
      );
    }
    final xmlStart = header['xmlStart'] as int;
    return (
      streamId: header['streamId'] as int,
      streamKey: encodedKey == null ? null : base64Decode(encodedKey),
      binaries: binaries,
      xmlText: utf8.decode(Uint8List.sublistView(data, xmlStart)),
    );
  }

  Map<String, dynamic> parseKdbxDatabase(
    Uint8List document,
    Map<String, Object?> params,
  ) {
    final encodedParams = Uint8List.fromList(utf8.encode(jsonEncode(params)));
    try {
      final result = _runBufferOperation(
        'safecode_parse_kdbx_v1',
        document,
        encodedParams,
        0,
      );
      if (result.status != 0) {
        final message = switch (result.status) {
          2 => '拒绝包含外部实体声明的 KDBX XML',
          3 => 'KDBX XML 超过节点、深度、解压后体积或附件安全上限',
          4 => 'KDBX 受保护字段流解密失败',
          _ => 'KDBX XML 格式无效或缺少必要字段',
        };
        throw FormatException(message);
      }
      final bytes = result.bytes!;
      try {
        return jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>;
      } finally {
        bytes.fillRange(0, bytes.length, 0);
      }
    } finally {
      encodedParams.fillRange(0, encodedParams.length, 0);
    }
  }

  Map<String, dynamic> parseOnePuxArchive(Uint8List archive) {
    final result = _runBufferOperation(
      'safecode_parse_1pux_v1',
      archive,
      Uint8List(0),
      0,
    );
    if (result.status != 0) {
      final message = switch (result.status) {
        2 => '.1pux 文件或解压后数据超过 128 MB，单个附件超过 25 MB 安全上限',
        3 => '.1pux 包含加密、路径穿越、重复路径或不支持的归档项',
        4 => '无效的 .1pux 文件：缺少唯一的 export.data',
        _ => '.1pux 压缩包、export.data 或附件数据无效',
      };
      throw FormatException(message);
    }
    final bytes = result.bytes!;
    try {
      return jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>;
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  Uint8List sealEncryptedBackup({
    required Uint8List snapshot,
    required String password,
    required int memoryKiB,
    required int iterations,
    required int parallelism,
    Uint8List? salt,
    required bool enforceMinimum,
  }) => _encryptedBackupPassword(
    input: snapshot,
    password: password,
    params: {
      'memoryKiB': memoryKiB,
      'iterations': iterations,
      'parallelism': parallelism,
      'salt': salt == null ? null : base64Encode(salt),
      'enforceMinimum': enforceMinimum,
    },
    operation: 0,
  );

  Uint8List openEncryptedBackup({
    required Uint8List envelope,
    required String password,
    required bool enforceMinimum,
  }) => _encryptedBackupPassword(
    input: envelope,
    password: password,
    params: {'enforceMinimum': enforceMinimum},
    operation: 1,
  );

  Uint8List sealAutoBackupV2({
    required Uint8List snapshot,
    required Uint8List backupKey,
    required Map<String, dynamic> kdf,
  }) => _encryptedBackup(
    input: snapshot,
    secret: backupKey,
    params: {'kdf': kdf, 'enforceMinimum': false},
    operation: 2,
  );

  Uint8List openAutoBackupV2({
    required Uint8List envelope,
    required String password,
    required bool enforceMinimum,
  }) => _encryptedBackupPassword(
    input: envelope,
    password: password,
    params: {'enforceMinimum': enforceMinimum},
    operation: 3,
  );

  Uint8List _encryptedBackupPassword({
    required Uint8List input,
    required String password,
    required Map<String, Object?> params,
    required int operation,
  }) {
    final passwordBytes = Uint8List.fromList(utf8.encode(password));
    try {
      return _encryptedBackup(
        input: input,
        secret: passwordBytes,
        params: params,
        operation: operation,
      );
    } finally {
      passwordBytes.fillRange(0, passwordBytes.length, 0);
    }
  }

  Uint8List _encryptedBackup({
    required Uint8List input,
    required Uint8List secret,
    required Map<String, Object?> params,
    required int operation,
  }) {
    final call = _library
        .lookupFunction<_EncryptedBackupNative, _EncryptedBackupDart>(
          'safecode_encrypted_backup_v1',
        );
    final release = _library.lookupFunction<_ReleaseSicNative, _ReleaseSicDart>(
      'safecode_release_sic_v1',
    );
    final paramBytes = Uint8List.fromList(utf8.encode(jsonEncode(params)));
    try {
      final result = _withBuffers(
        [
          input,
          secret,
          paramBytes,
          Uint8List(ffi.sizeOf<ffi.Pointer<ffi.Uint8>>()),
          Uint8List(ffi.sizeOf<ffi.Size>()),
        ],
        (p) {
          final out = p[3].cast<ffi.Pointer<ffi.Uint8>>();
          final len = p[4].cast<ffi.Size>();
          final status = call(
            p[0],
            input.length,
            p[1],
            secret.length,
            p[2],
            paramBytes.length,
            operation,
            out,
            len,
          );
          if (status != 0) return (status: status, bytes: null);
          try {
            return (
              status: 0,
              bytes: Uint8List.fromList(out.value.asTypedList(len.value)),
            );
          } finally {
            release(out.value, len.value);
          }
        },
      );
      switch (result.status) {
        case 0:
          return result.bytes!;
        case 2:
          throw const SafeCodeCryptoException(
            CryptoErrorCode.weakKdfParams,
            'Argon2id 参数低于安全下限',
          );
        case 3:
          throw const FormatException('备份文件超过 256 MB');
        case 4:
          throw const SafeCodeCryptoException(
            CryptoErrorCode.authenticationFailed,
            '备份密码错误或备份文件已被篡改',
          );
        case 1:
          throw const FormatException('不是有效的 SafeCode 加密备份文件');
        default:
          throw const FormatException('Rust 备份加解密失败');
      }
    } finally {
      paramBytes.fillRange(0, paramBytes.length, 0);
    }
  }

  Uint8List sha256UpdateFile(String path, int expectedBytes) {
    final size = (ByteData(
      8,
    )..setUint64(0, expectedBytes, Endian.little)).buffer.asUint8List();
    final result = _runBufferOperation(
      'safecode_key_crypto_v1',
      utf8.encode(path),
      size,
      14,
    );
    if (result.status != 0) throw FileSystemException('无法校验更新文件', path);
    return result.bytes!;
  }

  Uint8List kdbxAesKdf(Uint8List composite, Uint8List seed, int rounds) {
    if (seed.length != 32 || rounds < 1 || rounds > 2000000) {
      throw const FormatException('KDBX AES-KDF parameters');
    }
    final params = (ByteData(
      8,
    )..setUint64(0, rounds, Endian.little)).buffer.asUint8List();
    return _kdbxOperation(composite, 10, [seed, params]);
  }

  Uint8List kdbxDecryptAes(Uint8List data, Uint8List key, Uint8List iv) {
    if (key.length != 32 || iv.length != 16) {
      throw const FormatException('KDBX AES key or IV');
    }
    return _kdbxOperation(data, 11, [key, iv]);
  }

  Uint8List kdbxChacha(
    Uint8List data,
    Uint8List key,
    Uint8List nonce, {
    int offset = 0,
  }) {
    if (key.length != 32 || nonce.length != 12 || offset < 0) {
      throw const FormatException('KDBX ChaCha20 key, nonce or offset');
    }
    final position = (ByteData(
      8,
    )..setUint64(0, offset, Endian.little)).buffer.asUint8List();
    return _kdbxOperation(data, 12, [key, nonce, position]);
  }

  Uint8List kdbxSalsa(
    Uint8List data,
    Uint8List key,
    Uint8List nonce, {
    required int offset,
  }) {
    if (key.length != 32 || nonce.length != 8 || offset < 0) {
      throw const FormatException('KDBX Salsa20 key, nonce or offset');
    }
    final position = (ByteData(
      8,
    )..setUint64(0, offset, Endian.little)).buffer.asUint8List();
    return _kdbxOperation(data, 13, [key, nonce, position]);
  }

  Uint8List _kdbxOperation(
    Uint8List data,
    int operation,
    List<Uint8List> parts,
  ) {
    final params = (BytesBuilder(copy: true)..add(parts.first));
    for (final part in parts.skip(1)) {
      params.add(part);
    }
    final bytes = params.takeBytes();
    try {
      return _keyOperation(data, operation, bytes);
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  Uint8List hmacSha256(Uint8List key, Uint8List message) =>
      _keyOperation(key, 6, message);

  Uint8List signEs256(Uint8List pkcs8, Uint8List message) =>
      _keyOperation(pkcs8, 7, message);

  ({Uint8List publicPoint, Uint8List privateKey}) generateP256KeyPair() {
    final pair = _keyOperation(Uint8List(0), 8);
    return (
      publicPoint: Uint8List.sublistView(pair, 0, 65),
      privateKey: Uint8List.sublistView(pair, 65),
    );
  }

  Map<String, dynamic> createWebAuthnCredential({
    required String rpId,
    required String origin,
    required String challenge,
    required String userHandle,
    required String username,
  }) => _webAuthnOperation(0, {
    'rpId': rpId,
    'origin': origin,
    'challenge': challenge,
    'userHandle': userHandle,
    'username': username,
  });

  Map<String, dynamic> createWebAuthnAssertion({
    required String rpId,
    required String origin,
    required String challenge,
    required String credentialId,
    required String userHandle,
    required String privateKeyPkcs8,
  }) => _webAuthnOperation(1, {
    'rpId': rpId,
    'origin': origin,
    'challenge': challenge,
    'credentialId': credentialId,
    'userHandle': userHandle,
    'privateKeyPkcs8': privateKeyPkcs8,
  });

  Map<String, dynamic> _webAuthnOperation(
    int operation,
    Map<String, Object> request,
  ) {
    final input = Uint8List.fromList(utf8.encode(jsonEncode(request)));
    try {
      final result = _runBufferOperation(
        'safecode_webauthn_v1',
        input,
        Uint8List(0),
        operation,
      );
      if (result.status != 0) {
        throw const FormatException('通行密钥参数无效');
      }
      final output = result.bytes!;
      try {
        return jsonDecode(utf8.decode(output)) as Map<String, dynamic>;
      } finally {
        output.fillRange(0, output.length, 0);
      }
    } finally {
      input.fillRange(0, input.length, 0);
    }
  }

  Uint8List ed25519Public(Uint8List seed) => _keyOperation(seed, 1);

  Uint8List ed25519Sign(Uint8List seed, Uint8List message) =>
      _keyOperation(seed, 2, message);

  bool ed25519Verify(Uint8List key, Uint8List message, Uint8List signature) {
    if (key.length != 32 || signature.length != 64) {
      throw ArgumentError(
        'Ed25519 requires a 32-byte public key and a 64-byte signature',
      );
    }
    final combined = Uint8List(96)
      ..setRange(0, 32, key)
      ..setRange(32, 96, signature);
    return _keyOperation(combined, 3, message).single == 1;
  }

  ({Uint8List privateKey, Uint8List publicKey}) x25519Keypair(Uint8List seed) {
    final pair = _keyOperation(seed, 4);
    return (
      privateKey: Uint8List.sublistView(pair, 0, 32),
      publicKey: Uint8List.sublistView(pair, 32, 64),
    );
  }

  Uint8List deriveBridgeKey(Uint8List seed, Uint8List peer, String code) {
    final codeBytes = utf8.encode(code);
    if (peer.length != 32 || codeBytes.length != 6) {
      throw const FormatException('Invalid bridge key inputs');
    }
    final input = Uint8List(38)
      ..setRange(0, 32, peer)
      ..setRange(32, 38, codeBytes);
    try {
      return _keyOperation(seed, 5, input);
    } finally {
      input.fillRange(0, input.length, 0);
      codeBytes.fillRange(0, codeBytes.length, 0);
    }
  }

  Uint8List _keyOperation(Uint8List first, int operation, [Uint8List? second]) {
    final result = _runBufferOperation(
      'safecode_key_crypto_v1',
      first,
      second ?? Uint8List(0),
      operation,
    );
    _check(result.status);
    return result.bytes!;
  }

  ({int status, Object? data}) parseSafeInCloud(
    String input, {
    required bool csv,
  }) => _safeInCloudOperation(input, csv ? 2 : 3);

  Object? matchSafeInCloudCards(Map<String, Object?> request) =>
      _requireSafeInCloudData(request, 4);

  Object? mergeSafeInCloudFields(List<Map<String, Object?>> request) =>
      _requireSafeInCloudData(request, 5);

  Object? _requireSafeInCloudData(Object request, int operation) {
    final result = _safeInCloudOperation(jsonEncode(request), operation);
    if (result.status != 0) throw StateError('SafeInCloud 导入数据无效');
    return result.data;
  }

  ({int status, Object? data}) _safeInCloudOperation(
    String input,
    int operation,
  ) {
    final bytes = Uint8List.fromList(utf8.encode(input));
    try {
      final result = _runBufferOperation(
        'safecode_parse_sic_v1',
        bytes,
        Uint8List(0),
        operation,
      );
      final output = result.bytes;
      try {
        return (
          status: result.status,
          data: output == null ? null : jsonDecode(utf8.decode(output)),
        );
      } finally {
        if (output != null) output.fillRange(0, output.length, 0);
      }
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  Map<String, dynamic> planCloudSyncItems(Map<String, Object?> request) =>
      _planCloudSync(request, 0);

  Map<String, dynamic> planCloudSyncStructure(Map<String, Object?> request) =>
      _planCloudSync(request, 1);

  Map<String, dynamic> planCloudSyncConflicts(
    List<List<List<int?>>> histories,
  ) => _planCloudSync(histories, 2);

  Map<String, dynamic> planCloudSyncFolderOrder({
    required List<({String id, String? parentId})> folders,
    required List<String> existingFolderIds,
  }) => _planCloudSync({
    'folders': [
      for (final folder in folders)
        {'id': folder.id, 'parentId': folder.parentId},
    ],
    'existingFolderIds': existingFolderIds,
  }, 3);

  Map<String, dynamic> _planCloudSync(Object request, int operation) {
    final bytes = Uint8List.fromList(utf8.encode(jsonEncode(request)));
    final result = _runBufferOperation(
      'safecode_cloud_sync_plan_v1',
      bytes,
      Uint8List(0),
      operation,
    );
    if (result.status != 0) throw const FormatException('同步版本或条目元数据无效');
    return jsonDecode(utf8.decode(result.bytes!)) as Map<String, dynamic>;
  }

  /// Seals a vault item into its encrypted envelope.
  /// Returns the wrapped item key, the encrypted payload and the AAD version.
  ({String encryptedItemKey, String encryptedPayload, int aadVersion})
  sealItem({
    required String vaultId,
    required String itemId,
    required Uint8List vaultKey,
    required Uint8List payloadJson,
    required int algorithmId,
  }) {
    final call = _library.lookupFunction<_SealItemNative, _SealItemDart>(
      'safecode_seal_item_v1',
    );
    final release = _library.lookupFunction<_ReleaseSicNative, _ReleaseSicDart>(
      'safecode_release_sic_v1',
    );
    final vaultIdBytes = Uint8List.fromList(utf8.encode(vaultId));
    final itemIdBytes = Uint8List.fromList(utf8.encode(itemId));
    final result = _withBuffers(
      [
        vaultIdBytes,
        itemIdBytes,
        vaultKey,
        payloadJson,
        Uint8List(ffi.sizeOf<ffi.Pointer<ffi.Uint8>>()),
        Uint8List(ffi.sizeOf<ffi.Size>()),
      ],
      (p) {
        final out = p[4].cast<ffi.Pointer<ffi.Uint8>>();
        final len = p[5].cast<ffi.Size>();
        final status = call(
          p[0],
          vaultIdBytes.length,
          p[1],
          itemIdBytes.length,
          p[2],
          p[3],
          payloadJson.length,
          algorithmId,
          out,
          len,
        );
        if (status != 0) return (status: status, bytes: null);
        try {
          return (
            status: 0,
            bytes: len.value == 0
                ? Uint8List(0)
                : Uint8List.fromList(out.value.asTypedList(len.value)),
          );
        } finally {
          release(out.value, len.value);
        }
      },
    );
    if (result.status != 0) throw const FormatException('条目封装备名失败');
    final decoded =
        jsonDecode(utf8.decode(result.bytes!)) as Map<String, dynamic>;
    return (
      encryptedItemKey: decoded['encryptedItemKey'] as String,
      encryptedPayload: decoded['encryptedPayload'] as String,
      aadVersion: decoded['aadVersion'] as int,
    );
  }

  /// Decodes a Base32 TOTP secret.
  Uint8List totpDecodeBase32(String secret) {
    final result = _totpOperation(
      operation: 0,
      algorithmId: 1,
      secret: Uint8List.fromList(utf8.encode(secret)),
      counter: 0,
      digits: 6,
    );
    if (result.status != 0) throw const FormatException('Base32 密钥无效');
    return result.bytes!;
  }

  /// Generates an RFC 6238 TOTP code.
  /// Algorithm identifiers are 1 for SHA-1, 2 for SHA-256 and 3 for SHA-512.
  String totpCode({
    required int algorithmId,
    required Uint8List secret,
    required int counter,
    required int digits,
  }) {
    final result = _totpOperation(
      operation: 1,
      algorithmId: algorithmId,
      secret: secret,
      counter: counter,
      digits: digits,
    );
    if (result.status != 0) throw const FormatException('验证码参数无效');
    return utf8.decode(result.bytes!);
  }

  /// Parses an otpauth URI or plain Base32 secret.
  Map<String, dynamic>? totpParseUri(String input) {
    final result = _totpOperation(
      operation: 2,
      algorithmId: 1,
      secret: Uint8List.fromList(utf8.encode(input)),
      counter: 0,
      digits: 6,
    );
    if (result.status == 1) return null;
    if (result.status != 0) throw const FormatException('验证码配置无效');
    return jsonDecode(utf8.decode(result.bytes!)) as Map<String, dynamic>;
  }

  /// Parses or exports a general password-manager interchange format.
  /// [source] follows [GeneralImportSource] indices on the Dart side.
  ({int status, Uint8List? bytes}) generalImport({
    required int source,
    required Uint8List input,
    required bool export,
  }) {
    return _runBufferOperation(
      'safecode_general_import_v1',
      input,
      Uint8List(0),
      export ? source + 16 : source,
    );
  }

  /// Validates references and assembles a canonical v3 backup snapshot.
  Map<String, dynamic> buildBackupSnapshot(Map<String, Object?> request) {
    final input = Uint8List.fromList(utf8.encode(jsonEncode(request)));
    final result = _runBufferOperation(
      'safecode_build_backup_snapshot_v1',
      input,
      Uint8List(0),
      0,
    );
    if (result.status == 1) throw const FormatException('备份快照结构无效');
    if (result.status == 2) throw const FormatException('备份快照超过 256 MB');
    if (result.status != 0 || result.bytes == null) {
      throw StateError('Rust 备份快照生成失败');
    }
    final output = result.bytes!;
    try {
      return jsonDecode(utf8.decode(output)) as Map<String, dynamic>;
    } finally {
      output.fillRange(0, output.length, 0);
    }
  }

  Map<String, dynamic> analyzeSecurity(Map<String, Object?> request) {
    final input = Uint8List.fromList(utf8.encode(jsonEncode(request)));
    final result = _runBufferOperation(
      'safecode_security_audit_v1',
      input,
      Uint8List(0),
      0,
    );
    if (result.status == 1) throw const FormatException('安全审计数据无效');
    if (result.status == 2) throw const FormatException('安全审计条目过多');
    if (result.status != 0 || result.bytes == null) {
      throw StateError('Rust 安全审计失败');
    }
    final output = result.bytes!;
    try {
      return jsonDecode(utf8.decode(output)) as Map<String, dynamic>;
    } finally {
      output.fillRange(0, output.length, 0);
    }
  }

  /// Formats or parses the 256-bit recovery key.
  ({int status, Uint8List? bytes}) recoveryKey({
    required Uint8List input,
    required bool format,
  }) {
    return _runBufferOperation(
      'safecode_recovery_key_v1',
      input,
      Uint8List(0),
      format ? 0 : 1,
    );
  }

  ({int status, Uint8List? bytes}) _totpOperation({
    required int operation,
    required int algorithmId,
    required Uint8List secret,
    required int counter,
    required int digits,
  }) {
    final call = _library.lookupFunction<_TotpNative, _TotpDart>(
      'safecode_totp_v1',
    );
    final release = _library.lookupFunction<_ReleaseSicNative, _ReleaseSicDart>(
      'safecode_release_sic_v1',
    );
    return _withBuffers(
      [
        secret,
        Uint8List(ffi.sizeOf<ffi.Pointer<ffi.Uint8>>()),
        Uint8List(ffi.sizeOf<ffi.Size>()),
      ],
      (p) {
        final out = p[1].cast<ffi.Pointer<ffi.Uint8>>();
        final len = p[2].cast<ffi.Size>();
        final status = call(
          operation,
          algorithmId,
          p[0],
          secret.length,
          counter.toUnsigned(64),
          digits,
          out,
          len,
        );
        if (status != 0) return (status: status, bytes: null);
        try {
          return (
            status: 0,
            bytes: len.value == 0
                ? Uint8List(0)
                : Uint8List.fromList(out.value.asTypedList(len.value)),
          );
        } finally {
          release(out.value, len.value);
        }
      },
    );
  }

  /// Computes a digest of [data].
  /// Algorithm identifiers are 1 for SHA-1 and 2 for SHA-256.
  Uint8List hash(int algorithmId, Uint8List data) {
    final call = _library.lookupFunction<_HashNative, _HashDart>(
      'safecode_hash_v1',
    );
    final release = _library.lookupFunction<_ReleaseSicNative, _ReleaseSicDart>(
      'safecode_release_sic_v1',
    );
    final result = _withBuffers(
      [
        data,
        Uint8List(ffi.sizeOf<ffi.Pointer<ffi.Uint8>>()),
        Uint8List(ffi.sizeOf<ffi.Size>()),
      ],
      (p) {
        final out = p[1].cast<ffi.Pointer<ffi.Uint8>>();
        final len = p[2].cast<ffi.Size>();
        final status = call(algorithmId, p[0], data.length, out, len);
        if (status != 0) return (status: status, bytes: null);
        try {
          return (
            status: 0,
            bytes: Uint8List.fromList(out.value.asTypedList(len.value)),
          );
        } finally {
          release(out.value, len.value);
        }
      },
    );
    if (result.status != 0) throw const FormatException('哈希算法无效');
    return result.bytes!;
  }

  /// Returns [length] cryptographically secure random bytes.
  Uint8List randomBytes(int length) {
    final call = _library.lookupFunction<_RandomNative, _RandomDart>(
      'safecode_random_v1',
    );
    final release = _library.lookupFunction<_ReleaseSicNative, _ReleaseSicDart>(
      'safecode_release_sic_v1',
    );
    final result = _withBuffers(
      [
        Uint8List(ffi.sizeOf<ffi.Pointer<ffi.Uint8>>()),
        Uint8List(ffi.sizeOf<ffi.Size>()),
      ],
      (p) {
        final out = p[0].cast<ffi.Pointer<ffi.Uint8>>();
        final len = p[1].cast<ffi.Size>();
        final status = call(length, out, len);
        if (status != 0) return (status: status, bytes: null);
        try {
          return (
            status: 0,
            bytes: Uint8List.fromList(out.value.asTypedList(len.value)),
          );
        } finally {
          release(out.value, len.value);
        }
      },
    );
    if (result.status != 0) throw const FormatException('随机数生成失败');
    return result.bytes!;
  }

  Object? sqliteItems(
    String path,
    int operation,
    Object? request, {
    Uint8List? blob,
  }) {
    final result = _runBufferOperation(
      'safecode_sqlite_items_v1',
      Uint8List.fromList(utf8.encode(path)),
      blob ?? Uint8List.fromList(utf8.encode(jsonEncode(request))),
      operation,
    );
    switch (result.status) {
      case 0:
        final bytes = result.bytes!;
        if (bytes.isEmpty) return null;
        if (operation == 9) return bytes;
        return jsonDecode(utf8.decode(bytes));
      case 2:
        throw StateError('条目已彻底删除，请重新同步');
      case 3:
        throw StateError('Rust 测试版无法处理该保险库版本，原有数据已保留');
      case 4:
        throw StateError('保险库数据库暂忙，请重试');
      case 5:
        throw StateError('保险库数据库结构无法识别，原有数据已保留');
      case 6:
        throw StateError('保险库密钥已被其他操作修改，请重试');
      default:
        throw StateError('Rust 保险库数据库操作失败');
    }
  }

  ({int status, Uint8List? bytes}) _runBufferOperation(
    String symbol,
    Uint8List first,
    Uint8List second,
    int option,
  ) {
    final call = _library
        .lookupFunction<_BufferOperationNative, _BufferOperationDart>(symbol);
    final release = _library.lookupFunction<_ReleaseSicNative, _ReleaseSicDart>(
      'safecode_release_sic_v1',
    );
    return _withBuffers(
      [
        first,
        second,
        Uint8List(ffi.sizeOf<ffi.Pointer<ffi.Uint8>>()),
        Uint8List(ffi.sizeOf<ffi.Size>()),
      ],
      (p) {
        final out = p[2].cast<ffi.Pointer<ffi.Uint8>>();
        final len = p[3].cast<ffi.Size>();
        final status = call(
          p[0],
          first.length,
          p[1],
          second.length,
          option,
          out,
          len,
        );
        if (status != 0) return (status: status, bytes: null);
        try {
          return (
            status: 0,
            bytes: len.value == 0
                ? Uint8List(0)
                : Uint8List.fromList(out.value.asTypedList(len.value)),
          );
        } finally {
          release(out.value, len.value);
        }
      },
    );
  }

  static void _check(int rc) {
    if (rc == 0) return;
    if (rc == -2) {
      throw const SafeCodeCryptoException(
        CryptoErrorCode.authenticationFailed,
        '密文认证失败：密钥错误、AAD 不匹配或数据已被篡改',
      );
    }
    throw const SafeCodeCryptoException(
      CryptoErrorCode.invalidFormat,
      'Rust 加解密参数无效',
    );
  }
}
