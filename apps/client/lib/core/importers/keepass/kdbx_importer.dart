import 'dart:convert';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:cryptography/cryptography.dart' as crypto;
import 'package:path/path.dart' as p;
import 'package:uuid/uuid.dart';
import 'package:xml/xml.dart';

import '../../crypto/rust_argon2_ffi.dart';
import '../../vault/vault_models.dart';
import '../../vault/vault_repository.dart';

class KdbxAttachment {
  const KdbxAttachment({
    required this.fileName,
    required this.mimeType,
    required this.bytes,
  });

  final String fileName;
  final String mimeType;
  final Uint8List bytes;
}

class KdbxParsedFolder {
  const KdbxParsedFolder({
    required this.sourceUuid,
    required this.name,
    this.parentSourceUuid,
  });

  final String sourceUuid;
  final String name;
  final String? parentSourceUuid;
}

class KdbxParsedEntry {
  const KdbxParsedEntry({
    required this.sourceUuid,
    required this.folderSourceUuid,
    required this.itemType,
    required this.payload,
    required this.createdAt,
    required this.updatedAt,
    this.attachments = const [],
  });

  final String sourceUuid;
  final String? folderSourceUuid;
  final VaultItemType itemType;
  final VaultItemPayload payload;
  final DateTime createdAt;
  final DateTime updatedAt;
  final List<KdbxAttachment> attachments;
}

class KdbxParsedDatabase {
  const KdbxParsedDatabase({
    required this.majorVersion,
    required this.minorVersion,
    required this.databaseName,
    required this.folders,
    required this.entries,
  });

  final int majorVersion;
  final int minorVersion;
  final String databaseName;
  final List<KdbxParsedFolder> folders;
  final List<KdbxParsedEntry> entries;

  int get totalAttachments =>
      entries.fold<int>(0, (sum, e) => sum + e.attachments.length);
}

class KdbxImportReport {
  const KdbxImportReport({
    required this.foldersCreated,
    required this.itemsImported,
    required this.itemsSkipped,
    required this.attachmentsImported,
  });

  final int foldersCreated;
  final int itemsImported;
  final int itemsSkipped;
  final int attachmentsImported;
}

/// KeePass 原生 `.kdbx`（支持 KDBX 3.1 与 KDBX 4.x、主密码 + 可选密钥文件、嵌套分组、TOTP、自定义字段、密码历史与二进制附件）。
class KdbxImporter {
  KdbxImporter(this._repo);

  final VaultRepository _repo;
  static const _uuid = Uuid();

  static const int _sig1 = 0x9AA2D903;
  static const int _sig2 = 0xB54BFB67;
  static const int maxDecompressedBytes = 64 * 1024 * 1024;
  static const int maxAttachmentBytes = 25 * 1024 * 1024;

  static const _cipherAes256Hex = '31c1f2e6bf714350be5805216afc5aff';
  static const _cipherChaCha20Hex = 'd6038a2b8b6f4cb5a524339a31dbb59a';
  static const _kdfAesHex = 'c9d9f39a628a4460bf740d08c18a4fea';
  static const _kdfArgon2idHex = '9e298b1956db4773b23dfc3ec6f0a1e6';
  static const _kdfArgon2dHex = 'ef636ddf8c29444b91f7a9a403e30a0c';

  static final _sha256 = crypto.Sha256();
  static final _sha512 = crypto.Sha512();
  static final _hmacSha256 = crypto.Hmac.sha256();
  static final _rust = const bool.fromEnvironment('SAFECODE_RUST_BETA')
      ? RustVaultCrypto.open()
      : null;
  static final _aesCbc = crypto.AesCbc.with256bits(
    macAlgorithm: crypto.MacAlgorithm.empty,
  );
  static final _chacha20 = crypto.Chacha20(
    macAlgorithm: crypto.MacAlgorithm.empty,
  );

  /// 本地解密并解析 `.kdbx` 文件字节（支持 KDBX 3.1 与 4.x）。
  static Future<KdbxParsedDatabase> parseBytes({
    required Uint8List fileBytes,
    String? masterPassword,
    Uint8List? keyFileBytes,
  }) async {
    if (fileBytes.length < 32) {
      throw const FormatException('无效的 .kdbx 文件：文件过短');
    }
    if ((masterPassword == null || masterPassword.isEmpty) &&
        (keyFileBytes == null || keyFileBytes.isEmpty)) {
      throw const FormatException('请提供主密码或密钥文件');
    }

    if (_rust case RustVaultCrypto()) {
      final fileCopy = Uint8List.fromList(fileBytes);
      final password = Uint8List.fromList(utf8.encode(masterPassword ?? ''));
      final keyFile = Uint8List.fromList(keyFileBytes ?? Uint8List(0));
      try {
        final parsed = await Isolate.run(() {
          final data = RustVaultCrypto.open().importKdbx(
            fileBytes: fileCopy,
            password: password,
            keyFile: keyFile,
          );
          return _parseRustKdbxDatabase(data);
        });
        return parsed;
      } finally {
        password.fillRange(0, password.length, 0);
        keyFile.fillRange(0, keyFile.length, 0);
        fileCopy.fillRange(0, fileCopy.length, 0);
      }
    }

    final rust = _rust;
    final reader = _BinReader(fileBytes);
    final int minorVersion;
    final int majorVersion;
    final fields = <int, Uint8List>{};
    Map<String, dynamic>? kdfParams;
    if (rust != null) {
      const maxHeaderBytes = 4 * 1024 * 1024;
      final max = fileBytes.length.clamp(0, maxHeaderBytes);
      final header = rust.parseKdbxHeader(
        Uint8List.sublistView(fileBytes, 0, max),
      );
      minorVersion = header['minor'] as int;
      majorVersion = header['major'] as int;
      reader.offset = header['end'] as int;
      for (final entry in (header['fields'] as Map<String, dynamic>).entries) {
        final range = (entry.value as List).cast<int>();
        fields[int.parse(entry.key)] = Uint8List.sublistView(
          fileBytes,
          range[0],
          range[0] + range[1],
        );
      }
      kdfParams = header['kdf'] as Map<String, dynamic>?;
      if (kdfParams != null) {
        for (final key in [r'$UUID', 'S']) {
          final value = kdfParams[key];
          if (value is List) {
            final range = value.cast<int>();
            kdfParams[key] = Uint8List.sublistView(
              fileBytes,
              range[0],
              range[0] + range[1],
            );
          }
        }
      }
    } else {
      final sig1 = reader.readUint32LE();
      final sig2 = reader.readUint32LE();
      if (sig1 != _sig1 || sig2 != _sig2) {
        throw const FormatException('不是有效的 KeePass .kdbx 文件（文件头魔数不匹配）');
      }
      minorVersion = reader.readUint16LE();
      majorVersion = reader.readUint16LE();
      if (majorVersion != 3 && majorVersion != 4) {
        throw FormatException('暂不支持的 KDBX 版本: $majorVersion.$minorVersion');
      }
      while (true) {
        final id = reader.readUint8();
        final len = majorVersion >= 4
            ? reader.readUint32LE()
            : reader.readUint16LE();
        final value = reader.readBytes(len);
        if (id == 0) break;
        if (id == 11) {
          kdfParams = _parseVariantDictionary(value);
        } else if (id >= 2 && id <= 10) {
          fields[id] = value;
        }
      }
    }

    String cipherHex = _cipherAes256Hex;
    var compressionFlags = 0;
    Uint8List? masterSeed;
    Uint8List? transformSeed;
    var transformRounds = 0;
    Uint8List? encryptionIv;
    Uint8List? protectedStreamKey;
    Uint8List? streamStartBytes;
    var innerStreamId = 0;
    for (final MapEntry(key: id, value: data) in fields.entries) {
      switch (id) {
        case 2:
          cipherHex = _toHex(data);
        case 3:
          compressionFlags = _readU32LE(data, 0);
        case 4:
          masterSeed = data;
        case 5:
          transformSeed = data;
        case 6:
          transformRounds = _readU64LE(data, 0);
        case 7:
          encryptionIv = data;
        case 8:
          protectedStreamKey = data;
        case 9:
          streamStartBytes = data;
        case 10:
          innerStreamId = _readU32LE(data, 0);
      }
    }

    final headerEndOffset = reader.offset;
    final outerHeaderBytes = Uint8List.sublistView(
      fileBytes,
      0,
      headerEndOffset,
    );
    if (masterSeed == null || encryptionIv == null) {
      throw const FormatException('KDBX 头部缺少必要加密参数');
    }

    final compositeKey = await _deriveCompositeKey(
      masterPassword: masterPassword,
      keyFileBytes: keyFileBytes,
    );

    final Uint8List transformedKey;
    if (majorVersion == 3) {
      if (transformSeed == null || transformRounds <= 0) {
        throw const FormatException('KDBX 3.1 缺少 AES-KDF 参数');
      }
      transformedKey = await _deriveAesKdf(
        compositeKey: compositeKey,
        seed: transformSeed,
        rounds: transformRounds,
      );
    } else {
      if (kdfParams == null) {
        throw const FormatException('KDBX 4.x 缺少 KdfParameters');
      }
      transformedKey = await _deriveKdbx4Kdf(
        compositeKey: compositeKey,
        kdfParams: kdfParams,
      );
    }

    final masterKey = await _sha256Bytes(
      Uint8List.fromList([...masterSeed, ...transformedKey]),
    );

    String xmlText;
    final innerBinaries = <int, Uint8List>{};
    Uint8List? rustKdbxDocument;
    Map<String, Object?>? rustKdbxParams;

    if (majorVersion == 3) {
      final encryptedBody = reader.readRemaining();
      final decrypted = await _decryptPayload(
        cipherHex: cipherHex,
        ciphertext: encryptedBody,
        key: masterKey,
        iv: encryptionIv,
      );
      if (streamStartBytes == null ||
          decrypted.length < streamStartBytes.length ||
          !_constantTimeEquals(
            Uint8List.sublistView(decrypted, 0, streamStartBytes.length),
            streamStartBytes,
          )) {
        throw const FormatException('主密码或密钥文件不正确（KDBX 3.1 头部校验失败）');
      }
      final blockStreamData = Uint8List.sublistView(
        decrypted,
        streamStartBytes.length,
      );
      final streamPayload = rust == null
          ? await _readHashedBlockStream(blockStreamData)
          : rust.kdbxHashedBlocks(blockStreamData);
      final rawXmlBytes = _decodeKdbxPayload(
        streamPayload,
        compressionFlags,
        rust,
      );
      if (rust != null) {
        rustKdbxDocument = rawXmlBytes;
        rustKdbxParams = {
          'majorVersion': 3,
          'minorVersion': minorVersion,
          'streamId': innerStreamId,
          'protectedStreamKey': protectedStreamKey == null
              ? null
              : base64Encode(protectedStreamKey),
        };
      }
      xmlText = utf8.decode(rawXmlBytes);
    } else {
      final expectedHeaderSha = reader.readBytes(32);
      final expectedHeaderHmac = reader.readBytes(32);
      final actualHeaderSha = await _sha256Bytes(outerHeaderBytes);
      if (!_constantTimeEquals(actualHeaderSha, expectedHeaderSha)) {
        throw const FormatException('KDBX 4.x 文件头 SHA-256 校验失败，文件可能已损坏');
      }

      final hmacKeyBase = await _sha512Bytes(
        Uint8List.fromList([...masterSeed, ...transformedKey, 0x01]),
      );
      final headerHmacKey = await _hmacBlockKey(hmacKeyBase, -1);
      final actualHeaderHmac = await _hmacSha256Bytes(
        headerHmacKey,
        outerHeaderBytes,
      );
      if (!_constantTimeEquals(actualHeaderHmac, expectedHeaderHmac)) {
        throw const FormatException('主密码或密钥文件不正确（KDBX 4.x HMAC 校验失败）');
      }

      final blockStreamData = reader.readRemaining();
      final encryptedPayload = rust == null
          ? await _readHmacBlockStream(blockStreamData, hmacKeyBase)
          : rust.kdbxHmacBlocks(blockStreamData, hmacKeyBase);
      final decrypted = await _decryptPayload(
        cipherHex: cipherHex,
        ciphertext: encryptedPayload,
        key: masterKey,
        iv: encryptionIv,
      );
      final innerBytes = _decodeKdbxPayload(decrypted, compressionFlags, rust);

      if (rust != null) {
        rustKdbxDocument = innerBytes;
        rustKdbxParams = {'majorVersion': 4, 'minorVersion': minorVersion};
        final inner = rust.parseKdbxInnerHeader(innerBytes);
        innerStreamId = inner.streamId;
        protectedStreamKey = inner.streamKey;
        innerBinaries.addAll(inner.binaries);
        xmlText = inner.xmlText;
      } else {
        final innerReader = _BinReader(innerBytes);
        var binIndex = 0;
        var streamIdSeen = false;
        var streamKeySeen = false;
        var terminated = false;
        while (innerReader.remaining > 0) {
          final id = innerReader.readUint8();
          final len = innerReader.readUint32LE();
          final val = innerReader.readBytes(len);
          if (id == 0) {
            if (len != 0) {
              throw const FormatException('KDBX 内部头终止字段无效');
            }
            terminated = true;
            break;
          }
          switch (id) {
            case 1:
              if (streamIdSeen || val.length != 4) {
                throw const FormatException('KDBX 内部保护流 ID 无效或重复');
              }
              innerStreamId = _readU32LE(val, 0);
              streamIdSeen = true;
            case 2:
              if (streamKeySeen || val.isEmpty) {
                throw const FormatException('KDBX 内部保护流密钥无效或重复');
              }
              protectedStreamKey = val;
              streamKeySeen = true;
            case 3:
              if (val.isEmpty) {
                throw const FormatException('KDBX 内部头附件字段为空');
              }
              final flags = val[0];
              if ((flags & ~1) != 0) {
                throw const FormatException('KDBX 内部头附件标志无法识别');
              }
              final attachment = Uint8List.sublistView(val, 1);
              if (attachment.length > maxAttachmentBytes) {
                throw const FormatException('KDBX 附件超过 25 MB 安全上限');
              }
              innerBinaries[binIndex++] = attachment;
          }
        }
        if (!terminated || innerReader.remaining == 0) {
          throw const FormatException('KDBX 内部头缺少终止字段或 XML 内容');
        }
        final streamIsValid =
            (innerStreamId == 0 && protectedStreamKey == null) ||
            ((innerStreamId == 2 || innerStreamId == 3) &&
                protectedStreamKey != null);
        if (!streamIsValid) {
          throw const FormatException('KDBX 内部保护流参数无效');
        }
        xmlText = utf8.decode(innerReader.readRemaining());
      }
    }

    if (rust != null && rustKdbxDocument != null && rustKdbxParams != null) {
      return _parseRustKdbxDatabase(
        rust.parseKdbxDatabase(rustKdbxDocument, rustKdbxParams),
      );
    }

    final protectedCipher = await _ProtectedStreamCipher.create(
      streamId: innerStreamId,
      streamKey: protectedStreamKey,
    );

    try {
      return await _parseKeePassXml(
        xmlText: xmlText,
        majorVersion: majorVersion,
        minorVersion: minorVersion,
        innerBinaries: innerBinaries,
        protectedCipher: protectedCipher,
      );
    } finally {
      protectedCipher?.clear();
    }
  }

  static Future<Uint8List> _deriveCompositeKey({
    String? masterPassword,
    Uint8List? keyFileBytes,
  }) async {
    final parts = BytesBuilder(copy: false);
    if (masterPassword != null && masterPassword.isNotEmpty) {
      parts.add(
        await _sha256Bytes(Uint8List.fromList(utf8.encode(masterPassword))),
      );
    }
    if (keyFileBytes != null && keyFileBytes.isNotEmpty) {
      parts.add(await _parseKeyFile(keyFileBytes));
    }
    return _sha256Bytes(parts.takeBytes());
  }

  static Future<Uint8List> _parseKeyFile(Uint8List bytes) async {
    // 1. KeePass XML keyfile (v1.0 Base64 / v2.0 Hex)
    try {
      final text = utf8.decode(bytes).trim();
      if (text.startsWith('<?xml') || text.contains('<KeyFile>')) {
        if (text.contains('<!DOCTYPE') || text.contains('<!ENTITY')) {
          throw const FormatException('拒绝包含外部实体声明的密钥文件');
        }
        final doc = XmlDocument.parse(text);
        final dataEl = doc.findAllElements('Data').firstOrNull;
        if (dataEl != null) {
          final rawText = dataEl.innerText.replaceAll(RegExp(r'\s+'), '');
          if (RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(rawText)) {
            return _fromHex(rawText);
          }
          return base64Decode(rawText);
        }
      }
      // 2. 64-char hex file
      if (bytes.length == 64 && RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(text)) {
        return _fromHex(text);
      }
    } catch (e) {
      if (e is FormatException) rethrow;
    }
    // 3. Raw 32-byte binary keyfile
    if (bytes.length == 32) {
      return Uint8List.fromList(bytes);
    }
    // 4. Arbitrary file fallback: SHA-256
    return _sha256Bytes(bytes);
  }

  static Future<Uint8List> _deriveAesKdf({
    required Uint8List compositeKey,
    required Uint8List seed,
    required int rounds,
  }) async {
    if (rounds > 2000000) {
      throw FormatException('AES-KDF 轮数过高 ($rounds)，超过客户端安全上限');
    }
    if (_rust != null) {
      final seedBytes = Uint8List.fromList(seed);
      return Isolate.run(
        () =>
            RustVaultCrypto.open().kdbxAesKdf(compositeKey, seedBytes, rounds),
      );
    }
    final key = crypto.SecretKey(seed);
    final zeroIv = Uint8List(16);
    var left = Uint8List.fromList(compositeKey.sublist(0, 16));
    var right = Uint8List.fromList(compositeKey.sublist(16, 32));
    for (var i = 0; i < rounds; i++) {
      final b1 = await _aesCbc.encrypt(left, secretKey: key, nonce: zeroIv);
      left = Uint8List.fromList(b1.cipherText.sublist(0, 16));
      final b2 = await _aesCbc.encrypt(right, secretKey: key, nonce: zeroIv);
      right = Uint8List.fromList(b2.cipherText.sublist(0, 16));
    }
    return _sha256Bytes(Uint8List.fromList([...left, ...right]));
  }

  static Future<Uint8List> _deriveKdbx4Kdf({
    required Uint8List compositeKey,
    required Map<String, dynamic> kdfParams,
  }) async {
    final uuidBytes = kdfParams[r'$UUID'] as Uint8List?;
    if (uuidBytes == null) {
      throw const FormatException('KdfParameters 缺少 \$UUID');
    }
    final uuidHex = _toHex(uuidBytes);
    if (uuidHex == _kdfAesHex) {
      final seed = kdfParams['S'] as Uint8List?;
      final rounds = (kdfParams['R'] as int?) ?? 0;
      if (seed == null || rounds <= 0) {
        throw const FormatException('KDBX 4.x AES-KDF 参数无效');
      }
      return _deriveAesKdf(
        compositeKey: compositeKey,
        seed: seed,
        rounds: rounds,
      );
    }
    if (uuidHex == _kdfArgon2idHex) {
      final salt = kdfParams['S'] as Uint8List?;
      final memoryBytes = (kdfParams['M'] as int?) ?? 0;
      final iterations = (kdfParams['I'] as int?) ?? 0;
      final parallelism = (kdfParams['P'] as int?) ?? 1;
      if (salt == null || memoryBytes < 1024 || iterations < 1) {
        throw const FormatException('KDBX 4.x Argon2id 参数无效');
      }
      final memoryKiB = memoryBytes ~/ 1024;
      if (memoryKiB > 512 * 1024 || iterations > 100) {
        throw const FormatException('Argon2id 参数超出设备安全上限');
      }
      if (_rust != null && salt.length >= 8) {
        if (parallelism < 1 || parallelism > memoryKiB ~/ 8) {
          throw const FormatException('KDBX 4.x Argon2id 并行度无效');
        }
        final saltBytes = Uint8List.fromList(salt);
        return Isolate.run(
          () =>
              RustArgon2Ffi.tryDerive(
                passwordBytes: compositeKey,
                salt: saltBytes,
                memoryKiB: memoryKiB,
                iterations: iterations,
                parallelism: parallelism,
              ) ??
              (throw const FormatException('KDBX 4.x Argon2id 派生失败')),
        );
      }
      final argon = crypto.Argon2id(
        memory: memoryKiB,
        parallelism: parallelism,
        iterations: iterations,
        hashLength: 32,
      );
      final derived = await argon.deriveKey(
        secretKey: crypto.SecretKey(compositeKey),
        nonce: salt,
      );
      return Uint8List.fromList(await derived.extractBytes());
    }
    if (uuidHex == _kdfArgon2dHex) {
      throw const FormatException(
        '当前 .kdbx 使用 Argon2d KDF；请在 KeePassXC 中将数据库 KDF 切换为 Argon2id 或 AES-KDF 后再导入',
      );
    }
    throw FormatException('不支持的 KDBX KDF 类型: $uuidHex');
  }

  static Future<Uint8List> _decryptPayload({
    required String cipherHex,
    required Uint8List ciphertext,
    required Uint8List key,
    required Uint8List iv,
  }) async {
    final rust = _rust;
    if (rust != null) {
      if (cipherHex == _cipherAes256Hex) {
        return rust.kdbxDecryptAes(ciphertext, key, iv);
      }
      if (cipherHex == _cipherChaCha20Hex) {
        return rust.kdbxChacha(ciphertext, key, iv);
      }
    }
    final secretKey = crypto.SecretKey(key);
    if (cipherHex == _cipherAes256Hex) {
      final pt = await _aesCbc.decrypt(
        crypto.SecretBox(ciphertext, nonce: iv, mac: crypto.Mac.empty),
        secretKey: secretKey,
      );
      return Uint8List.fromList(pt);
    }
    if (cipherHex == _cipherChaCha20Hex) {
      final pt = await _chacha20.decrypt(
        crypto.SecretBox(ciphertext, nonce: iv, mac: crypto.Mac.empty),
        secretKey: secretKey,
      );
      return Uint8List.fromList(pt);
    }
    throw FormatException('不支持的 KDBX 加密算法: $cipherHex');
  }

  static Future<Uint8List> _readHashedBlockStream(Uint8List data) async {
    final reader = _BinReader(data);
    final out = BytesBuilder(copy: false);
    var expectedIndex = 0;
    var outputLength = 0;
    while (reader.remaining > 0) {
      final blockIndex = reader.readUint32LE();
      if (blockIndex != expectedIndex++) {
        throw const FormatException('KDBX 3.1 数据块索引不连续');
      }
      final blockHash = reader.readBytes(32);
      final blockSize = reader.readUint32LE();
      if (blockSize == 0) {
        if (!blockHash.every((b) => b == 0) || reader.remaining != 0) {
          throw const FormatException('KDBX 3.1 结束块校验失败');
        }
        return out.takeBytes();
      }
      if (blockSize > maxDecompressedBytes - outputLength) {
        throw const FormatException('KDBX 解压前数据超过 64 MB 安全上限');
      }
      final blockData = reader.readBytes(blockSize);
      final actualHash = await _sha256Bytes(blockData);
      if (!_constantTimeEquals(actualHash, blockHash)) {
        throw const FormatException('KDBX 3.1 数据块 SHA-256 校验失败');
      }
      out.add(blockData);
      outputLength += blockSize;
    }
    throw const FormatException('KDBX 3.1 数据块缺少结束块');
  }

  static Future<Uint8List> _readHmacBlockStream(
    Uint8List data,
    Uint8List hmacKeyBase,
  ) async {
    final reader = _BinReader(data);
    final out = BytesBuilder(copy: false);
    var blockIndex = 0;
    var outputLength = 0;
    while (reader.remaining > 0) {
      final expectedHmac = reader.readBytes(32);
      final sizeBytes = reader.readBytes(4);
      final blockSize = _readU32LE(sizeBytes, 0);
      final blockData = blockSize > 0
          ? reader.readBytes(blockSize)
          : Uint8List(0);

      final blockKey = await _hmacBlockKey(hmacKeyBase, blockIndex);
      final idxBytes = _u64LEBytes(blockIndex);
      final macInput = Uint8List.fromList([
        ...idxBytes,
        ...sizeBytes,
        ...blockData,
      ]);
      final actualHmac = await _hmacSha256Bytes(blockKey, macInput);
      if (!_constantTimeEquals(actualHmac, expectedHmac)) {
        throw FormatException('KDBX 4.x 数据块 #$blockIndex HMAC 校验失败');
      }
      if (blockSize == 0) {
        if (reader.remaining != 0) {
          throw const FormatException('KDBX 4.x 数据块结束块后存在残留数据');
        }
        return out.takeBytes();
      }
      if (blockSize > maxDecompressedBytes - outputLength) {
        throw const FormatException('KDBX 解密后数据超过 64 MB 安全上限');
      }
      out.add(blockData);
      outputLength += blockSize;
      blockIndex++;
    }
    throw const FormatException('KDBX 4.x 数据块缺少结束块');
  }

  static Future<Uint8List> _hmacBlockKey(
    Uint8List hmacKeyBase,
    int blockIndex,
  ) async {
    final idxBytes = blockIndex < 0
        ? Uint8List.fromList(List.filled(8, 0xFF))
        : _u64LEBytes(blockIndex);
    return _sha512Bytes(Uint8List.fromList([...idxBytes, ...hmacKeyBase]));
  }

  static Uint8List _decodeKdbxPayload(
    Uint8List payload,
    int compressionFlags,
    RustVaultCrypto? rust,
  ) {
    switch (compressionFlags) {
      case 0:
        return payload;
      case 1:
        return rust == null
            ? _safeGzipDecode(payload)
            : rust.kdbxGunzip(payload);
      default:
        throw const FormatException('KDBX 使用了不支持的压缩算法');
    }
  }

  static Uint8List _safeGzipDecode(Uint8List compressed) {
    final out = OutputMemoryStream();
    const GZipDecoder().decodeStream(InputMemoryStream(compressed), out);
    final bytes = out.getBytes();
    if (bytes.length > maxDecompressedBytes) {
      throw const FormatException('KDBX 解压后体积超过 64 MB 安全上限');
    }
    return bytes;
  }

  static Map<String, dynamic> _parseVariantDictionary(Uint8List bytes) {
    final reader = _BinReader(bytes);
    final version = reader.readUint16LE();
    if ((version & 0xFF00) != 0x0100) {
      throw FormatException(
        '不支持的 VariantDictionary 版本: 0x${version.toRadixString(16)}',
      );
    }
    final result = <String, dynamic>{};
    while (reader.remaining > 0) {
      final type = reader.readUint8();
      if (type == 0) break;
      final nameLen = reader.readUint32LE();
      final name = utf8.decode(reader.readBytes(nameLen));
      final valLen = reader.readUint32LE();
      final rawVal = reader.readBytes(valLen);
      result[name] = switch (type) {
        0x04 => _readU32LE(rawVal, 0),
        0x05 => _readU64LE(rawVal, 0),
        0x08 => rawVal.isNotEmpty && rawVal[0] != 0,
        0x0C => ByteData.sublistView(rawVal).getInt32(0, Endian.little),
        0x0D => ByteData.sublistView(rawVal).getInt64(0, Endian.little),
        0x18 => utf8.decode(rawVal),
        0x42 => rawVal,
        _ => rawVal,
      };
    }
    return result;
  }

  static Future<KdbxParsedDatabase> _parseKeePassXml({
    required String xmlText,
    required int majorVersion,
    required int minorVersion,
    required Map<int, Uint8List> innerBinaries,
    required _ProtectedStreamCipher? protectedCipher,
  }) async {
    if (xmlText.contains('<!DOCTYPE') || xmlText.contains('<!ENTITY')) {
      throw const FormatException('拒绝包含外部实体声明的 KDBX XML');
    }
    final doc = XmlDocument.parse(xmlText);
    final rootEl = doc.rootElement;
    final metaEl = rootEl.getElement('Meta');
    final dbName =
        metaEl?.getElement('DatabaseName')?.innerText.trim() ?? 'KeePass';

    // 合并 KDBX 3.1 <Meta><Binaries> 与 KDBX 4.x Inner Header 二进制附件
    final binaryPool = <String, Uint8List>{
      for (final e in innerBinaries.entries) '${e.key}': e.value,
    };
    final metaBins = metaEl?.getElement('Binaries');
    if (metaBins != null) {
      for (final bin in metaBins.findElements('Binary')) {
        final id = bin.getAttribute('ID');
        if (id == null) continue;
        final raw = base64Decode(bin.innerText.replaceAll(RegExp(r'\s+'), ''));
        final compressed =
            (bin.getAttribute('Compressed') ?? '').toLowerCase() == 'true';
        final decoded = compressed ? _safeGzipDecode(raw) : raw;
        if (decoded.length <= maxAttachmentBytes) {
          binaryPool[id] = decoded;
        }
      }
    }

    final folders = <KdbxParsedFolder>[];
    final entries = <KdbxParsedEntry>[];

    Future<void> walkGroup(
      XmlElement groupEl,
      String? parentUuid,
      bool isRoot,
    ) async {
      final groupUuid = _extractUuid(groupEl);
      final groupName = groupEl.getElement('Name')?.innerText.trim() ?? '';
      final lowerName = groupName.toLowerCase();
      if (!isRoot && (lowerName == 'recycle bin' || lowerName == '回收站')) {
        return;
      }

      String? currentFolderUuid = parentUuid;
      if (!isRoot && groupName.isNotEmpty) {
        folders.add(
          KdbxParsedFolder(
            sourceUuid: groupUuid,
            name: groupName,
            parentSourceUuid: parentUuid,
          ),
        );
        currentFolderUuid = groupUuid;
      }

      for (final entryEl in groupEl.findElements('Entry')) {
        final parsed = await _parseEntry(
          entryEl,
          folderUuid: currentFolderUuid,
          binaryPool: binaryPool,
          protectedCipher: protectedCipher,
        );
        if (parsed != null) entries.add(parsed);
      }

      for (final childGroup in groupEl.findElements('Group')) {
        await walkGroup(childGroup, currentFolderUuid, false);
      }
    }

    final rootGroup = rootEl.getElement('Root')?.getElement('Group');
    if (rootGroup != null) {
      await walkGroup(rootGroup, null, true);
    }

    return KdbxParsedDatabase(
      majorVersion: majorVersion,
      minorVersion: minorVersion,
      databaseName: dbName.isNotEmpty ? dbName : 'KeePass',
      folders: folders,
      entries: entries,
    );
  }

  static Future<KdbxParsedEntry?> _parseEntry(
    XmlElement entryEl, {
    required String? folderUuid,
    required Map<String, Uint8List> binaryPool,
    required _ProtectedStreamCipher? protectedCipher,
  }) async {
    final entryUuid = _extractUuid(entryEl);
    var title = '';
    var username = '';
    var password = '';
    var url = '';
    var notes = '';
    var totpUri = '';
    var totpSecret = '';
    final customFields = <CustomField>[];

    for (final strEl in entryEl.findElements('String')) {
      final key = strEl.getElement('Key')?.innerText.trim() ?? '';
      final valEl = strEl.getElement('Value');
      if (key.isEmpty || valEl == null) continue;
      final isProtected =
          (valEl.getAttribute('Protected') ?? '').toLowerCase() == 'true';
      final rawText = valEl.innerText;
      final value = isProtected && rawText.isNotEmpty && protectedCipher != null
          ? await protectedCipher.unprotectBase64(rawText)
          : rawText;

      switch (key) {
        case 'Title':
          title = value;
        case 'UserName':
          username = value;
        case 'Password':
          password = value;
        case 'URL':
          url = value;
        case 'Notes':
          notes = value;
        case 'otp':
          totpUri = value.trim();
        case 'TimeOtp-Secret-Base32':
          totpSecret = value.trim();
        default:
          if (value.isNotEmpty) {
            customFields.add(
              CustomField(
                id: _uuid.v4(),
                label: key,
                value: value,
                isProtected: isProtected,
                fieldType: isProtected ? 'password' : 'text',
              ),
            );
          }
      }
    }

    if (totpUri.isEmpty && totpSecret.isNotEmpty) {
      final label = Uri.encodeComponent(title.isNotEmpty ? title : 'KeePass');
      totpUri = 'otpauth://totp/$label?secret=$totpSecret';
    }

    // 密码历史 (<History><Entry>...)
    final history = <PasswordHistoryEntry>[];
    final histEl = entryEl.getElement('History');
    if (histEl != null) {
      for (final hEntry in histEl.findElements('Entry')) {
        String hPwd = '';
        for (final s in hEntry.findElements('String')) {
          final k = s.getElement('Key')?.innerText.trim();
          final v = s.getElement('Value');
          if (v == null) continue;
          final isProt =
              (v.getAttribute('Protected') ?? '').toLowerCase() == 'true';
          final text =
              isProt && v.innerText.isNotEmpty && protectedCipher != null
              ? await protectedCipher.unprotectBase64(v.innerText)
              : v.innerText;
          if (k == 'Password') hPwd = text;
        }
        if (hPwd.isNotEmpty) {
          history.add(
            PasswordHistoryEntry(
              password: hPwd,
              changedAt:
                  _parseTime(
                    hEntry
                        .getElement('Times')
                        ?.getElement('LastModificationTime')
                        ?.innerText,
                  ) ??
                  DateTime.now().toUtc(),
            ),
          );
        }
      }
    }

    // 二进制附件 (<Binary><Key>name</Key><Value Ref="0"/></Binary>)
    final attachments = <KdbxAttachment>[];
    for (final binEl in entryEl.findElements('Binary')) {
      final name = p.basename(
        (binEl.getElement('Key')?.innerText ?? 'attachment.bin').trim(),
      );
      final valEl = binEl.getElement('Value');
      final refId = valEl?.getAttribute('Ref');
      Uint8List? attBytes;
      if (refId != null && binaryPool.containsKey(refId)) {
        attBytes = binaryPool[refId];
      } else if (valEl != null && valEl.innerText.trim().isNotEmpty) {
        attBytes = base64Decode(valEl.innerText.replaceAll(RegExp(r'\s+'), ''));
      }
      if (attBytes != null &&
          attBytes.isNotEmpty &&
          attBytes.length <= maxAttachmentBytes) {
        attachments.add(
          KdbxAttachment(
            fileName: name.isNotEmpty ? name : 'attachment.bin',
            mimeType: _guessMime(name),
            bytes: attBytes,
          ),
        );
      }
    }

    final tagsRaw = entryEl.getElement('Tags')?.innerText.trim() ?? '';
    final tags = tagsRaw
        .split(RegExp(r'[;,]'))
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();

    final timesEl = entryEl.getElement('Times');
    final now = DateTime.now().toUtc();
    final createdAt =
        _parseTime(timesEl?.getElement('CreationTime')?.innerText) ?? now;
    final updatedAt =
        _parseTime(timesEl?.getElement('LastModificationTime')?.innerText) ??
        createdAt;

    final itemType =
        (username.isEmpty &&
            password.isEmpty &&
            url.isEmpty &&
            notes.isNotEmpty)
        ? VaultItemType.secureNote
        : VaultItemType.websiteLogin;

    return KdbxParsedEntry(
      sourceUuid: entryUuid,
      folderSourceUuid: folderUuid,
      itemType: itemType,
      createdAt: createdAt,
      updatedAt: updatedAt,
      attachments: attachments,
      payload: VaultItemPayload(
        title: title.isNotEmpty ? title : 'KeePass 条目',
        username: username,
        password: password,
        urls: url.isNotEmpty ? [url] : const [],
        notes: notes,
        totpUri: totpUri,
        tags: tags,
        customFields: customFields,
        passwordHistory: history,
        importSourceId: 'kdbx:$entryUuid',
      ),
    );
  }

  static KdbxParsedDatabase _parseRustKdbxDatabase(Map<String, dynamic> data) {
    final now = DateTime.now().toUtc();
    final folderUuidMap = <String, String>{};
    final folders = <KdbxParsedFolder>[];
    for (final raw in (data['folders'] as List).cast<Map<String, dynamic>>()) {
      final originalUuid = raw['sourceUuid'] as String? ?? '';
      final sourceUuid = originalUuid.isEmpty ? _uuid.v4() : originalUuid;
      final rawParent = raw['parentSourceUuid'] as String?;
      final parentSourceUuid = rawParent == null
          ? null
          : (folderUuidMap[rawParent] ?? rawParent);
      if (originalUuid.isNotEmpty) {
        folderUuidMap[originalUuid] = sourceUuid;
      }
      folders.add(
        KdbxParsedFolder(
          sourceUuid: sourceUuid,
          name: raw['name'] as String? ?? '',
          parentSourceUuid: parentSourceUuid,
        ),
      );
    }

    final entries = <KdbxParsedEntry>[];
    for (final raw in (data['entries'] as List).cast<Map<String, dynamic>>()) {
      final rawSourceUuid = raw['sourceUuid'] as String? ?? '';
      final sourceUuid = rawSourceUuid.isEmpty ? _uuid.v4() : rawSourceUuid;
      final rawFolderUuid = raw['folderSourceUuid'] as String?;
      final folderSourceUuid = rawFolderUuid == null
          ? null
          : (folderUuidMap[rawFolderUuid] ?? rawFolderUuid);
      final rawPayload = raw['payload'] as Map<String, dynamic>;
      final customFields = <CustomField>[];
      for (final field
          in (rawPayload['customFields'] as List? ??
                  const <Map<String, dynamic>>[])
              .cast<Map<String, dynamic>>()) {
        customFields.add(
          CustomField(
            id: _uuid.v4(),
            label: field['label'] as String? ?? '',
            value: field['value'] as String? ?? '',
            isProtected: field['isProtected'] as bool? ?? false,
            fieldType: field['fieldType'] as String? ?? 'text',
          ),
        );
      }
      final passwordHistory = <PasswordHistoryEntry>[];
      for (final history
          in (rawPayload['passwordHistory'] as List? ??
                  const <Map<String, dynamic>>[])
              .cast<Map<String, dynamic>>()) {
        passwordHistory.add(
          PasswordHistoryEntry(
            password: history['password'] as String? ?? '',
            changedAt: _parseTime(history['changedAtRaw'] as String?) ?? now,
          ),
        );
      }
      final attachments = <KdbxAttachment>[];
      for (final attachment
          in (raw['attachments'] as List? ?? const <Map<String, dynamic>>[])
              .cast<Map<String, dynamic>>()) {
        final encodedBytes = attachment['bytes'] as String? ?? '';
        final bytes = encodedBytes.isEmpty
            ? Uint8List(0)
            : base64Decode(encodedBytes);
        if (bytes.isEmpty || bytes.length > maxAttachmentBytes) continue;
        attachments.add(
          KdbxAttachment(
            fileName: attachment['fileName'] as String? ?? 'attachment.bin',
            mimeType:
                attachment['mimeType'] as String? ?? 'application/octet-stream',
            bytes: bytes,
          ),
        );
      }

      final createdAt = _parseTime(raw['createdAtRaw'] as String?) ?? now;
      final updatedAt = _parseTime(raw['updatedAtRaw'] as String?) ?? createdAt;
      final itemType = VaultItemType.fromCode(raw['itemType'] as int? ?? 0);
      entries.add(
        KdbxParsedEntry(
          sourceUuid: sourceUuid,
          folderSourceUuid: folderSourceUuid,
          itemType: itemType,
          createdAt: createdAt,
          updatedAt: updatedAt,
          attachments: attachments,
          payload: VaultItemPayload(
            title: rawPayload['title'] as String? ?? 'KeePass 条目',
            username: rawPayload['username'] as String? ?? '',
            password: rawPayload['password'] as String? ?? '',
            urls: (rawPayload['urls'] as List? ?? const <String>[])
                .cast<String>(),
            notes: rawPayload['notes'] as String? ?? '',
            totpUri: rawPayload['totpUri'] as String? ?? '',
            tags: (rawPayload['tags'] as List? ?? const <String>[])
                .cast<String>(),
            customFields: customFields,
            passwordHistory: passwordHistory,
            importSourceId: 'kdbx:$sourceUuid',
          ),
        ),
      );
    }

    return KdbxParsedDatabase(
      majorVersion: data['majorVersion'] as int,
      minorVersion: data['minorVersion'] as int,
      databaseName: data['databaseName'] as String? ?? 'KeePass',
      folders: folders,
      entries: entries,
    );
  }

  /// 将解析后的 `.kdbx` 数据库写入 SafeCode（还原嵌套分组树与加密附件）。
  Future<KdbxImportReport> executeImport({
    required KdbxParsedDatabase database,
    required String targetVaultId,
    bool skipDuplicates = true,
  }) async {
    final folderIdMap = <String, String>{};
    var foldersCreated = 0;

    for (final folder in database.folders) {
      final parentId = folder.parentSourceUuid != null
          ? folderIdMap[folder.parentSourceUuid!]
          : null;
      final created = await _repo.createFolder(
        vaultId: targetVaultId,
        name: folder.name,
        parentId: parentId,
      );
      folderIdMap[folder.sourceUuid] = created.id;
      foldersCreated++;
    }

    final existingSourceIds = _repo
        .listAllItems(vaultId: targetVaultId)
        .where((i) => !i.isDeleted && i.payload.importSourceId != null)
        .map((i) => i.payload.importSourceId!)
        .toSet();

    var skipped = 0;
    var attachmentsCount = 0;
    final batch =
        <
          ({
            VaultItem item,
            List<({String fileName, String mimeType, Uint8List bytes})>
            rawAttachments,
          })
        >[];

    for (final entry in database.entries) {
      if (skipDuplicates &&
          entry.payload.importSourceId != null &&
          existingSourceIds.contains(entry.payload.importSourceId!)) {
        skipped++;
        continue;
      }
      final rawAtts = entry.attachments
          .map(
            (a) => (fileName: a.fileName, mimeType: a.mimeType, bytes: a.bytes),
          )
          .toList();
      attachmentsCount += rawAtts.length;
      batch.add((
        item: VaultItem(
          id: _uuid.v4(),
          vaultId: targetVaultId,
          folderId: entry.folderSourceUuid != null
              ? folderIdMap[entry.folderSourceUuid!]
              : null,
          type: entry.itemType,
          payload: entry.payload,
          createdAt: entry.createdAt,
          updatedAt: entry.updatedAt,
        ),
        rawAttachments: rawAtts,
      ));
    }

    final imported = batch.isEmpty
        ? 0
        : await _repo.importBatchAtomically(
            vaultId: targetVaultId,
            entries: batch,
          );

    return KdbxImportReport(
      foldersCreated: foldersCreated,
      itemsImported: imported,
      itemsSkipped: skipped,
      attachmentsImported: attachmentsCount,
    );
  }

  static String _extractUuid(XmlElement el) {
    final raw = el.getElement('UUID')?.innerText.trim() ?? '';
    if (raw.isEmpty) return _uuid.v4();
    try {
      return _toHex(base64Decode(raw));
    } catch (_) {
      return raw;
    }
  }

  static DateTime? _parseTime(String? raw) {
    if (raw == null || raw.trim().isEmpty) return null;
    final trimmed = raw.trim();
    final iso = DateTime.tryParse(trimmed);
    if (iso != null) return iso.toUtc();
    // KDBX 4.x base64-encoded int64 seconds since 0001-01-01T00:00:00Z
    try {
      final bytes = base64Decode(trimmed);
      if (bytes.length == 8) {
        final secsSince0001 = ByteData.sublistView(bytes)
            .getInt64(0, Endian.little);
        const unixEpochOffsetSecs = 62135596800;
        return DateTime.fromMillisecondsSinceEpoch(
          (secsSince0001 - unixEpochOffsetSecs) * 1000,
          isUtc: true,
        );
      }
    } catch (_) {}
    return null;
  }

  static String _guessMime(String fileName) {
    final ext = p.extension(fileName).toLowerCase();
    return switch (ext) {
      '.pdf' => 'application/pdf',
      '.png' => 'image/png',
      '.jpg' || '.jpeg' => 'image/jpeg',
      '.txt' => 'text/plain',
      '.json' => 'application/json',
      _ => 'application/octet-stream',
    };
  }

  static Future<Uint8List> _sha256Bytes(Uint8List input) async =>
      _rust?.sha256(input) ??
      Uint8List.fromList((await _sha256.hash(input)).bytes);

  static Future<Uint8List> _sha512Bytes(Uint8List input) async =>
      _rust?.sha512(input) ??
      Uint8List.fromList((await _sha512.hash(input)).bytes);

  static Future<Uint8List> _hmacSha256Bytes(
    Uint8List key,
    Uint8List msg,
  ) async =>
      _rust?.hmacSha256(key, msg) ??
      Uint8List.fromList(
        (await _hmacSha256.calculateMac(
          msg,
          secretKey: crypto.SecretKey(key),
        )).bytes,
      );

  static int _readU32LE(Uint8List b, int offset) =>
      ByteData.sublistView(b).getUint32(offset, Endian.little);

  static int _readU64LE(Uint8List b, int offset) =>
      ByteData.sublistView(b).getUint64(offset, Endian.little);

  static Uint8List _u64LEBytes(int v) {
    final bd = ByteData(8)..setUint64(0, v, Endian.little);
    return bd.buffer.asUint8List();
  }

  static String _toHex(Uint8List bytes) =>
      bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

  static Uint8List _fromHex(String hex) {
    final out = Uint8List(hex.length ~/ 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
    }
    return out;
  }

  static bool _constantTimeEquals(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }
}

class _BinReader {
  _BinReader(this.bytes);

  final Uint8List bytes;
  int offset = 0;

  int get remaining => bytes.length - offset;

  int readUint8() {
    if (remaining < 1) throw const FormatException('KDBX 数据意外截断');
    return bytes[offset++];
  }

  int readUint16LE() {
    if (remaining < 2) throw const FormatException('KDBX 数据意外截断');
    final v = ByteData.sublistView(
      bytes,
      offset,
      offset + 2,
    ).getUint16(0, Endian.little);
    offset += 2;
    return v;
  }

  int readUint32LE() {
    if (remaining < 4) throw const FormatException('KDBX 数据意外截断');
    final v = ByteData.sublistView(
      bytes,
      offset,
      offset + 4,
    ).getUint32(0, Endian.little);
    offset += 4;
    return v;
  }

  Uint8List readBytes(int count) {
    if (count < 0 || remaining < count) {
      throw const FormatException('KDBX 字段长度越界');
    }
    final slice = Uint8List.fromList(bytes.sublist(offset, offset + count));
    offset += count;
    return slice;
  }

  Uint8List readRemaining() {
    final slice = Uint8List.fromList(bytes.sublist(offset));
    offset = bytes.length;
    return slice;
  }
}

/// KDBX 内层受保护字符串解密流（支持 Salsa20 [id=2] 与 ChaCha20 [id=3]）。
class _ProtectedStreamCipher {
  _ProtectedStreamCipher._(this._key, this._nonce, [this._salsa]);

  final _Salsa20Stream? _salsa;
  final Uint8List _key;
  final Uint8List _nonce;
  int _offset = 0;

  void clear() {
    _key.fillRange(0, _key.length, 0);
    _nonce.fillRange(0, _nonce.length, 0);
    _salsa?.clear();
  }

  static Future<_ProtectedStreamCipher?> create({
    required int streamId,
    required Uint8List? streamKey,
  }) async {
    if (streamKey == null || streamKey.isEmpty) return null;
    if (streamId == 2) {
      final key = await KdbxImporter._sha256Bytes(streamKey);
      final iv = Uint8List.fromList(const [
        0xE8,
        0x30,
        0x09,
        0x4B,
        0x97,
        0x20,
        0x5D,
        0x2A,
      ]);
      return _ProtectedStreamCipher._(
        key,
        iv,
        KdbxImporter._rust == null ? _Salsa20Stream(key, iv) : null,
      );
    }
    if (streamId == 3) {
      final hash = await KdbxImporter._sha512Bytes(streamKey);
      try {
        return _ProtectedStreamCipher._(
          hash.sublist(0, 32),
          hash.sublist(32, 44),
        );
      } finally {
        hash.fillRange(0, hash.length, 0);
      }
    }
    return null;
  }

  Future<String> unprotectBase64(String b64) async {
    final ct = base64Decode(b64.replaceAll(RegExp(r'\s+'), ''));
    if (ct.isEmpty) return '';
    final rust = KdbxImporter._rust;
    final Uint8List plain;
    if (rust != null) {
      plain = _nonce.length == 8
          ? rust.kdbxSalsa(ct, _key, _nonce, offset: _offset)
          : rust.kdbxChacha(ct, _key, _nonce, offset: _offset);
    } else if (_salsa != null) {
      plain = _salsa.xorBytes(ct);
    } else {
      final zeros = Uint8List(_offset + ct.length);
      final box = await crypto.Chacha20(macAlgorithm: crypto.MacAlgorithm.empty)
          .encrypt(zeros, secretKey: crypto.SecretKey(_key), nonce: _nonce);
      plain = Uint8List(ct.length);
      for (var i = 0; i < ct.length; i++) {
        plain[i] = ct[i] ^ box.cipherText[_offset + i];
      }
    }
    _offset += ct.length;
    try {
      return utf8.decode(plain);
    } finally {
      plain.fillRange(0, plain.length, 0);
    }
  }
}

/// 标准 Salsa20/20 流密码（用于 KDBX 3.1 ProtectedStream）。
class _Salsa20Stream {
  _Salsa20Stream(Uint8List key, Uint8List nonce) {
    assert(key.length == 32 && nonce.length == 8);
    final k = ByteData.sublistView(key);
    final n = ByteData.sublistView(nonce);
    _state[0] = 0x61707865;
    _state[1] = k.getUint32(0, Endian.little);
    _state[2] = k.getUint32(4, Endian.little);
    _state[3] = k.getUint32(8, Endian.little);
    _state[4] = k.getUint32(12, Endian.little);
    _state[5] = 0x3320646e;
    _state[6] = n.getUint32(0, Endian.little);
    _state[7] = n.getUint32(4, Endian.little);
    _state[8] = 0;
    _state[9] = 0;
    _state[10] = 0x79622d32;
    _state[11] = k.getUint32(16, Endian.little);
    _state[12] = k.getUint32(20, Endian.little);
    _state[13] = k.getUint32(24, Endian.little);
    _state[14] = k.getUint32(28, Endian.little);
    _state[15] = 0x6b206574;
  }

  final Uint32List _state = Uint32List(16);
  final Uint8List _block = Uint8List(64);
  int _blockPos = 64;

  void clear() {
    _state.fillRange(0, _state.length, 0);
    _block.fillRange(0, _block.length, 0);
  }

  static int _rotl32(int v, int c) =>
      ((v << c) & 0xFFFFFFFF) | ((v & 0xFFFFFFFF) >>> (32 - c));

  void _nextBlock() {
    final x = Uint32List.fromList(_state);
    for (var i = 0; i < 10; i++) {
      x[4] ^= _rotl32((x[0] + x[12]) & 0xFFFFFFFF, 7);
      x[8] ^= _rotl32((x[4] + x[0]) & 0xFFFFFFFF, 9);
      x[12] ^= _rotl32((x[8] + x[4]) & 0xFFFFFFFF, 13);
      x[0] ^= _rotl32((x[12] + x[8]) & 0xFFFFFFFF, 18);

      x[9] ^= _rotl32((x[5] + x[1]) & 0xFFFFFFFF, 7);
      x[13] ^= _rotl32((x[9] + x[5]) & 0xFFFFFFFF, 9);
      x[1] ^= _rotl32((x[13] + x[9]) & 0xFFFFFFFF, 13);
      x[5] ^= _rotl32((x[1] + x[13]) & 0xFFFFFFFF, 18);

      x[14] ^= _rotl32((x[10] + x[6]) & 0xFFFFFFFF, 7);
      x[2] ^= _rotl32((x[14] + x[10]) & 0xFFFFFFFF, 9);
      x[6] ^= _rotl32((x[2] + x[14]) & 0xFFFFFFFF, 13);
      x[10] ^= _rotl32((x[6] + x[2]) & 0xFFFFFFFF, 18);

      x[3] ^= _rotl32((x[15] + x[11]) & 0xFFFFFFFF, 7);
      x[7] ^= _rotl32((x[3] + x[15]) & 0xFFFFFFFF, 9);
      x[11] ^= _rotl32((x[7] + x[3]) & 0xFFFFFFFF, 13);
      x[15] ^= _rotl32((x[11] + x[7]) & 0xFFFFFFFF, 18);

      x[1] ^= _rotl32((x[0] + x[3]) & 0xFFFFFFFF, 7);
      x[2] ^= _rotl32((x[1] + x[0]) & 0xFFFFFFFF, 9);
      x[3] ^= _rotl32((x[2] + x[1]) & 0xFFFFFFFF, 13);
      x[0] ^= _rotl32((x[3] + x[2]) & 0xFFFFFFFF, 18);

      x[6] ^= _rotl32((x[5] + x[4]) & 0xFFFFFFFF, 7);
      x[7] ^= _rotl32((x[6] + x[5]) & 0xFFFFFFFF, 9);
      x[4] ^= _rotl32((x[7] + x[6]) & 0xFFFFFFFF, 13);
      x[5] ^= _rotl32((x[4] + x[7]) & 0xFFFFFFFF, 18);

      x[11] ^= _rotl32((x[10] + x[9]) & 0xFFFFFFFF, 7);
      x[8] ^= _rotl32((x[11] + x[10]) & 0xFFFFFFFF, 9);
      x[9] ^= _rotl32((x[8] + x[11]) & 0xFFFFFFFF, 13);
      x[10] ^= _rotl32((x[9] + x[8]) & 0xFFFFFFFF, 18);

      x[12] ^= _rotl32((x[15] + x[14]) & 0xFFFFFFFF, 7);
      x[13] ^= _rotl32((x[12] + x[15]) & 0xFFFFFFFF, 9);
      x[14] ^= _rotl32((x[13] + x[12]) & 0xFFFFFFFF, 13);
      x[15] ^= _rotl32((x[14] + x[13]) & 0xFFFFFFFF, 18);
    }
    final bd = ByteData.sublistView(_block);
    for (var i = 0; i < 16; i++) {
      bd.setUint32(i * 4, (x[i] + _state[i]) & 0xFFFFFFFF, Endian.little);
    }
    _state[8] = (_state[8] + 1) & 0xFFFFFFFF;
    if (_state[8] == 0) _state[9] = (_state[9] + 1) & 0xFFFFFFFF;
    _blockPos = 0;
  }

  Uint8List xorBytes(Uint8List input) {
    final out = Uint8List(input.length);
    for (var i = 0; i < input.length; i++) {
      if (_blockPos >= 64) _nextBlock();
      out[i] = input[i] ^ _block[_blockPos++];
    }
    return out;
  }
}
