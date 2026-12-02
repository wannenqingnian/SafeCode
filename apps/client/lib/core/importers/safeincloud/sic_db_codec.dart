import 'dart:convert';
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:cryptography/cryptography.dart' as crypto;

import '../../crypto/rust_argon2_ffi.dart';
import 'sic_models.dart';

/// SafeInCloud 原生加密数据库 (.db) 二进制格式探测器与本地解密器
/// 参考开源项目 Alezy80/SIC2KeePass (MIT License) 公开的数据库格式结构。
class SicDbCodec {
  /// SafeInCloud 数据库标准 2 字节 Magic Number (Little-Endian: 0x0505 = 1285)
  static const int expectedMagic = 1285;

  /// 已验证兼容的数据库架构版本集合（未验证版本绝不盲目宣称支持）
  static const Set<int> verifiedSchemaVersions = {1};

  /// 防压缩炸弹：解压后最大允许字节数（默认 256 MiB）
  static const int defaultMaxDecompressedBytes = 256 * 1024 * 1024;

  static final _aesCbc = crypto.AesCbc.with256bits(
    macAlgorithm: crypto.MacAlgorithm.empty,
  );
  static final _rust = const bool.fromEnvironment('SAFECODE_RUST_BETA')
      ? RustVaultCrypto.open()
      : null;

  /// 自动识别文件格式与版本（基于文件头魔数/内容，不依赖扩展名）
  static SicDetectedHeader detectHeader(Uint8List bytes, {String? fileName}) {
    final rust = _rust;
    if (rust != null) {
      final detected = rust.detectSafeInCloud(bytes, fileName ?? '');
      return SicDetectedHeader(
        format: SicFileFormat.values.byName(
          detected['format'] as String? ?? SicFileFormat.unknown.name,
        ),
        magic: detected['magic'] as int?,
        schemaVersion: detected['schemaVersion'] as int?,
        isVerifiedVersion: detected['isVerifiedVersion'] as bool? ?? false,
        description: detected['description'] as String? ?? '无法识别的文件格式',
      );
    }
    if (bytes.length >= 3) {
      final magic = bytes[0] | (bytes[1] << 8);
      final sver = bytes[2];
      if (magic == expectedMagic) {
        final verified = verifiedSchemaVersions.contains(sver);
        return SicDetectedHeader(
          format: SicFileFormat.nativeDb,
          magic: magic,
          schemaVersion: sver,
          isVerifiedVersion: verified,
          description: verified
              ? 'SafeInCloud 原生加密数据库 (Magic: $magic, 版本 v$sver · 已验证兼容)'
              : 'SafeInCloud 原生加密数据库 (Magic: $magic, 版本 v$sver · 暂未验证)',
        );
      }
    }

    // 检查是否为 UTF-8 XML
    final prefixLen = min(bytes.length, 512);
    final prefixText = utf8
        .decode(bytes.sublist(0, prefixLen), allowMalformed: true)
        .trimLeft();
    if (prefixText.startsWith('<?xml') ||
        prefixText.startsWith('<database') ||
        prefixText.startsWith('\uFEFF<?xml') ||
        prefixText.startsWith('\uFEFF<database')) {
      return const SicDetectedHeader(
        format: SicFileFormat.xml,
        isVerifiedVersion: true,
        description: 'SafeInCloud XML 导出文件',
      );
    }

    // 检查是否为 CSV（通过扩展名或逗号分隔表头启发式识别）
    final lowerName = (fileName ?? '').toLowerCase();
    if (lowerName.endsWith('.csv') ||
        (prefixText.contains(',') && prefixText.contains('\n'))) {
      return const SicDetectedHeader(
        format: SicFileFormat.csv,
        isVerifiedVersion: true,
        description: 'SafeInCloud CSV 导出文件',
      );
    }

    return const SicDetectedHeader(
      format: SicFileFormat.unknown,
      isVerifiedVersion: false,
      description: '无法识别的文件格式',
    );
  }

  /// 纯本地解密 SafeInCloud 原生 .db 文件，返回明文 XML 字符串（绝不生成临时文件）
  static Future<({int schemaVersion, String xmlContent})> decryptNativeDb({
    required Uint8List fileBytes,
    required String masterPassword,
    int maxDecompressedBytes = defaultMaxDecompressedBytes,
  }) async {
    if (const bool.fromEnvironment('SAFECODE_RUST_BETA')) {
      if (maxDecompressedBytes < 0) {
        throw ArgumentError.value(maxDecompressedBytes, 'maxDecompressedBytes');
      }
      return Isolate.run(() {
        final password = Uint8List.fromList(utf8.encode(masterPassword));
        try {
          final result = RustVaultCrypto.open().decryptSafeInCloud(
            fileBytes,
            password,
            maxDecompressedBytes,
          );
          final xml = result.xml;
          if (xml != null) {
            try {
              return (schemaVersion: 1, xmlContent: utf8.decode(xml));
            } finally {
              _zeroize(xml);
            }
          }
          throw switch (result.status) {
            1 => const SicImportException(
              SicImportErrorCode.invalidFormat,
              '文件头魔数不匹配',
            ),
            2 => const SicImportException(
              SicImportErrorCode.unsupportedVersion,
              'SafeInCloud 数据库版本尚未通过兼容性验证',
            ),
            4 => const SicImportException(
              SicImportErrorCode.invalidPassword,
              '主密码错误或文件头已损坏',
            ),
            5 => const SicImportException(
              SicImportErrorCode.decompressionLimitExceeded,
              '解压后数据超过安全上限',
            ),
            _ => const SicImportException(
              SicImportErrorCode.corruptedFile,
              'SafeInCloud 数据库已损坏',
            ),
          };
        } finally {
          _zeroize(password);
        }
      });
    }
    if (fileBytes.length < 16) {
      throw const SicImportException(
        SicImportErrorCode.corruptedFile,
        '文件过小或已损坏，不是有效的 SafeInCloud 数据库',
      );
    }

    final reader = _ByteReader(fileBytes);
    final magic = reader.readUint16LE();
    if (magic != expectedMagic) {
      throw SicImportException(
        SicImportErrorCode.invalidFormat,
        '文件头魔数不匹配 (实际: $magic, 期望: $expectedMagic)',
        fallbackHint: '请确认选择的是 SafeInCloud.db 文件，或改用 XML/CSV 导入。',
      );
    }

    final sver = reader.readUint8();
    if (!verifiedSchemaVersions.contains(sver)) {
      throw SicImportException(
        SicImportErrorCode.unsupportedVersion,
        '检测到 SafeInCloud 数据库版本 v$sver，当前版本尚未通过兼容性验证',
        fallbackHint: '为确保数据安全，请在原版 SafeInCloud 中导出 XML 或 CSV 后使用备用导入。',
      );
    }

    final salt = reader.readLengthPrefixedBytes('salt');
    final iv = reader.readLengthPrefixedBytes('iv');
    final salt2 = reader.readLengthPrefixedBytes('salt2');
    final encryptedBlock = reader.readLengthPrefixedBytes('inner_block');
    final encryptedPayload = reader.readRemaining();

    if (iv.length != 16 || encryptedBlock.isEmpty || encryptedPayload.isEmpty) {
      throw const SicImportException(
        SicImportErrorCode.corruptedFile,
        '数据库头字段长度异常，文件可能已截断或损坏',
      );
    }

    final passwordBytes = Uint8List.fromList(utf8.encode(masterPassword));
    Uint8List? skey;
    Uint8List? decryptedInner;
    Uint8List? pass2;
    Uint8List? decryptedZlib;

    try {
      // 1. 外层密钥派生：PBKDF2-HMAC-SHA1 (10,000 次迭代, 32 字节 AES-256 密钥)
      skey = await _pbkdf2Sha1(
        passwordBytes,
        salt,
        iterations: 10000,
        length: 32,
      );

      // 2. 解密内层元数据块
      try {
        decryptedInner = await _aesCbcDecrypt(encryptedBlock, skey, iv);
      } catch (_) {
        throw const SicImportException(
          SicImportErrorCode.invalidPassword,
          '主密码错误或文件头已损坏',
        );
      }

      // 3. 解析内层参数 (iv2, pass2, check)
      final innerReader = _ByteReader(decryptedInner);
      final iv2 = innerReader.readLengthPrefixedBytes('iv2');
      pass2 = innerReader.readLengthPrefixedBytes('pass2');
      final check = innerReader.readLengthPrefixedBytes('check');

      if (iv2.length != 16 || pass2.length != 32 || check.isEmpty) {
        throw const SicImportException(
          SicImportErrorCode.invalidPassword,
          '主密码错误（内层密钥结构校验失败）',
        );
      }

      // 4. 密码校验：PBKDF2-HMAC-SHA1(pass2, salt2, 1000, check.length) == check
      final computedCheck = await _pbkdf2Sha1(
        pass2,
        salt2,
        iterations: 1000,
        length: check.length,
      );
      if (!_constantTimeEquals(computedCheck, check)) {
        throw const SicImportException(
          SicImportErrorCode.invalidPassword,
          '主密码错误，请检查后重试',
        );
      }

      // 5. 内层解密主数据负载
      try {
        decryptedZlib = await _aesCbcDecrypt(encryptedPayload, pass2, iv2);
      } catch (_) {
        throw const SicImportException(
          SicImportErrorCode.corruptedFile,
          '数据库主数据解密失败，文件可能已损坏',
        );
      }

      // 6. 防压缩炸弹的安全 zlib 解压
      final xmlBytes = _safeZlibDecompress(
        decryptedZlib,
        maxOutputBytes: maxDecompressedBytes,
      );
      final xmlContent = utf8.decode(xmlBytes);
      return (schemaVersion: sver, xmlContent: xmlContent);
    } finally {
      _zeroize(passwordBytes);
      if (skey != null) _zeroize(skey);
      if (decryptedInner != null) _zeroize(decryptedInner);
      if (pass2 != null) _zeroize(pass2);
      if (decryptedZlib != null) _zeroize(decryptedZlib);
    }
  }

  /// 生成标准 SafeInCloud v1 二进制 .db 文件（仅供自动化测试构造虚构样本，验证真实加解密链路）
  static Future<Uint8List> encodeNativeDbForTest({
    required String xmlContent,
    required String masterPassword,
    int schemaVersion = 1,
    Uint8List? rawZlibPayloadOverride,
  }) async {
    final rng = Random.secure();
    Uint8List randBytes(int len) =>
        Uint8List.fromList(List<int>.generate(len, (_) => rng.nextInt(256)));

    final salt = randBytes(32);
    final iv = randBytes(16);
    final salt2 = randBytes(32);
    final iv2 = randBytes(16);
    final pass2 = randBytes(32);

    final passwordBytes = Uint8List.fromList(utf8.encode(masterPassword));
    final skey = await _pbkdf2Sha1(
      passwordBytes,
      salt,
      iterations: 10000,
      length: 32,
    );
    final check = await _pbkdf2Sha1(pass2, salt2, iterations: 1000, length: 32);

    final innerBuf = BytesBuilder()
      ..addByte(iv2.length)
      ..add(iv2)
      ..addByte(pass2.length)
      ..add(pass2)
      ..addByte(check.length)
      ..add(check);
    final encBlock = await _aesCbcEncrypt(innerBuf.toBytes(), skey, iv);

    final zlibBytes =
        rawZlibPayloadOverride ??
        Uint8List.fromList(const ZLibEncoder().encode(utf8.encode(xmlContent)));
    final encPayload = await _aesCbcEncrypt(zlibBytes, pass2, iv2);

    final out = BytesBuilder()
      ..addByte(expectedMagic & 0xFF)
      ..addByte((expectedMagic >> 8) & 0xFF)
      ..addByte(schemaVersion)
      ..addByte(salt.length)
      ..add(salt)
      ..addByte(iv.length)
      ..add(iv)
      ..addByte(salt2.length)
      ..add(salt2)
      ..addByte(encBlock.length)
      ..add(encBlock)
      ..add(encPayload);
    return out.toBytes();
  }

  static Uint8List _safeZlibDecompress(
    Uint8List compressed, {
    required int maxOutputBytes,
  }) {
    try {
      final outStream = OutputMemoryStream();
      const ZLibDecoder().decodeStream(
        InputMemoryStream(compressed),
        outStream,
      );
      final bytes = outStream.getBytes();
      if (bytes.length > maxOutputBytes) {
        throw SicImportException(
          SicImportErrorCode.decompressionLimitExceeded,
          '解压后数据超过安全上限 (${maxOutputBytes ~/ (1024 * 1024)} MiB)，疑似压缩炸弹攻击',
        );
      }
      return bytes;
    } on SicImportException {
      rethrow;
    } catch (e) {
      throw SicImportException(
        SicImportErrorCode.corruptedFile,
        'zlib 解压失败，文件可能已损坏: $e',
      );
    }
  }

  static Future<Uint8List> _pbkdf2Sha1(
    Uint8List secret,
    Uint8List salt, {
    required int iterations,
    required int length,
  }) async {
    final pbkdf2 = crypto.Pbkdf2(
      macAlgorithm: crypto.Hmac.sha1(),
      iterations: iterations,
      bits: length * 8,
    );
    final derived = await pbkdf2.deriveKey(
      secretKey: crypto.SecretKey(secret),
      nonce: salt,
    );
    return Uint8List.fromList(await derived.extractBytes());
  }

  static Future<Uint8List> _aesCbcEncrypt(
    Uint8List plaintext,
    Uint8List key,
    Uint8List iv,
  ) async {
    final box = await _aesCbc.encrypt(
      plaintext,
      secretKey: crypto.SecretKey(key),
      nonce: iv,
    );
    return Uint8List.fromList(box.cipherText);
  }

  static Future<Uint8List> _aesCbcDecrypt(
    Uint8List ciphertext,
    Uint8List key,
    Uint8List iv,
  ) async {
    final box = crypto.SecretBox(ciphertext, nonce: iv, mac: crypto.Mac.empty);
    final plain = await _aesCbc.decrypt(box, secretKey: crypto.SecretKey(key));
    return Uint8List.fromList(plain);
  }

  static bool _constantTimeEquals(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  static void _zeroize(Uint8List bytes) {
    bytes.fillRange(0, bytes.length, 0);
  }
}

class _ByteReader {
  _ByteReader(this._bytes);

  final Uint8List _bytes;
  int _offset = 0;

  int readUint8() {
    if (_offset + 1 > _bytes.length) {
      throw const SicImportException(
        SicImportErrorCode.corruptedFile,
        '读取二进制头越界，文件已截断',
      );
    }
    return _bytes[_offset++];
  }

  int readUint16LE() {
    if (_offset + 2 > _bytes.length) {
      throw const SicImportException(
        SicImportErrorCode.corruptedFile,
        '读取魔数越界，文件已截断',
      );
    }
    final v = _bytes[_offset] | (_bytes[_offset + 1] << 8);
    _offset += 2;
    return v;
  }

  Uint8List readLengthPrefixedBytes(String fieldName) {
    final len = readUint8();
    if (_offset + len > _bytes.length) {
      throw SicImportException(
        SicImportErrorCode.corruptedFile,
        '字段 $fieldName 长度越界，文件已截断',
      );
    }
    final slice = Uint8List.fromList(_bytes.sublist(_offset, _offset + len));
    _offset += len;
    return slice;
  }

  Uint8List readRemaining() {
    if (_offset >= _bytes.length) return Uint8List(0);
    final slice = Uint8List.fromList(_bytes.sublist(_offset));
    _offset = _bytes.length;
    return slice;
  }
}
