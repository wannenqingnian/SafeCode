import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:cryptography/cryptography.dart' as crypto;
import 'package:path/path.dart' as p;
import 'package:uuid/uuid.dart';
import 'package:xml/xml.dart';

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

    final reader = _BinReader(fileBytes);
    final sig1 = reader.readUint32LE();
    final sig2 = reader.readUint32LE();
    if (sig1 != _sig1 || sig2 != _sig2) {
      throw const FormatException('不是有效的 KeePass .kdbx 文件（文件头魔数不匹配）');
    }
    final minorVersion = reader.readUint16LE();
    final majorVersion = reader.readUint16LE();
    if (majorVersion != 3 && majorVersion != 4) {
      throw FormatException('暂不支持的 KDBX 版本: $majorVersion.$minorVersion');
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
    Map<String, dynamic>? kdfParams;

    while (true) {
      final fieldId = reader.readUint8();
      final fieldLen =
          majorVersion >= 4 ? reader.readUint32LE() : reader.readUint16LE();
      final data = reader.readBytes(fieldLen);
      if (fieldId == 0) break;
      switch (fieldId) {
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
        case 11:
          kdfParams = _parseVariantDictionary(data);
      }
    }

    final headerEndOffset = reader.offset;
    final outerHeaderBytes = Uint8List.sublistView(fileBytes, 0, headerEndOffset);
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

    final masterKey = await _sha256Bytes(Uint8List.fromList([
      ...masterSeed,
      ...transformedKey,
    ]));

    String xmlText;
    final innerBinaries = <int, Uint8List>{};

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
      final streamPayload = await _readHashedBlockStream(
        Uint8List.sublistView(decrypted, streamStartBytes.length),
      );
      final rawXmlBytes = compressionFlags == 1
          ? _safeGzipDecode(streamPayload)
          : streamPayload;
      xmlText = utf8.decode(rawXmlBytes);
    } else {
      final expectedHeaderSha = reader.readBytes(32);
      final expectedHeaderHmac = reader.readBytes(32);
      final actualHeaderSha = await _sha256Bytes(outerHeaderBytes);
      if (!_constantTimeEquals(actualHeaderSha, expectedHeaderSha)) {
        throw const FormatException('KDBX 4.x 文件头 SHA-256 校验失败，文件可能已损坏');
      }

      final hmacKeyBase = await _sha512Bytes(Uint8List.fromList([
        ...masterSeed,
        ...transformedKey,
        0x01,
      ]));
      final headerHmacKey = await _hmacBlockKey(hmacKeyBase, -1);
      final actualHeaderHmac = await _hmacSha256Bytes(headerHmacKey, outerHeaderBytes);
      if (!_constantTimeEquals(actualHeaderHmac, expectedHeaderHmac)) {
        throw const FormatException('主密码或密钥文件不正确（KDBX 4.x HMAC 校验失败）');
      }

      final encryptedPayload = await _readHmacBlockStream(
        reader.readRemaining(),
        hmacKeyBase,
      );
      final decrypted = await _decryptPayload(
        cipherHex: cipherHex,
        ciphertext: encryptedPayload,
        key: masterKey,
        iv: encryptionIv,
      );
      final innerBytes = compressionFlags == 1
          ? _safeGzipDecode(decrypted)
          : decrypted;

      final innerReader = _BinReader(innerBytes);
      var binIndex = 0;
      while (true) {
        final id = innerReader.readUint8();
        final len = innerReader.readUint32LE();
        final val = innerReader.readBytes(len);
        if (id == 0) break;
        switch (id) {
          case 1:
            innerStreamId = _readU32LE(val, 0);
          case 2:
            protectedStreamKey = val;
          case 3:
            if (val.isNotEmpty) {
              innerBinaries[binIndex++] = Uint8List.sublistView(val, 1);
            }
        }
      }
      xmlText = utf8.decode(innerReader.readRemaining());
    }

    final protectedCipher = await _ProtectedStreamCipher.create(
      streamId: innerStreamId,
      streamKey: protectedStreamKey,
    );

    return _parseKeePassXml(
      xmlText: xmlText,
      majorVersion: majorVersion,
      minorVersion: minorVersion,
      innerBinaries: innerBinaries,
      protectedCipher: protectedCipher,
    );
  }

  static Future<Uint8List> _deriveCompositeKey({
    String? masterPassword,
    Uint8List? keyFileBytes,
  }) async {
    final parts = BytesBuilder(copy: false);
    if (masterPassword != null && masterPassword.isNotEmpty) {
      parts.add(await _sha256Bytes(Uint8List.fromList(utf8.encode(masterPassword))));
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
      return _deriveAesKdf(compositeKey: compositeKey, seed: seed, rounds: rounds);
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
    while (reader.remaining > 0) {
      final blockIndex = reader.readUint32LE();
      if (blockIndex != expectedIndex++) {
        throw const FormatException('KDBX 3.1 数据块索引不连续');
      }
      final blockHash = reader.readBytes(32);
      final blockSize = reader.readUint32LE();
      if (blockSize == 0) {
        if (!blockHash.every((b) => b == 0)) {
          throw const FormatException('KDBX 3.1 结束块校验失败');
        }
        break;
      }
      final blockData = reader.readBytes(blockSize);
      final actualHash = await _sha256Bytes(blockData);
      if (!_constantTimeEquals(actualHash, blockHash)) {
        throw const FormatException('KDBX 3.1 数据块 SHA-256 校验失败');
      }
      out.add(blockData);
    }
    return out.takeBytes();
  }

  static Future<Uint8List> _readHmacBlockStream(
    Uint8List data,
    Uint8List hmacKeyBase,
  ) async {
    final reader = _BinReader(data);
    final out = BytesBuilder(copy: false);
    var blockIndex = 0;
    while (reader.remaining > 0) {
      final expectedHmac = reader.readBytes(32);
      final sizeBytes = reader.readBytes(4);
      final blockSize = _readU32LE(sizeBytes, 0);
      final blockData = blockSize > 0 ? reader.readBytes(blockSize) : Uint8List(0);

      final blockKey = await _hmacBlockKey(hmacKeyBase, blockIndex);
      final idxBytes = _u64LEBytes(blockIndex);
      final macInput = Uint8List.fromList([...idxBytes, ...sizeBytes, ...blockData]);
      final actualHmac = await _hmacSha256Bytes(blockKey, macInput);
      if (!_constantTimeEquals(actualHmac, expectedHmac)) {
        throw FormatException('KDBX 4.x 数据块 #$blockIndex HMAC 校验失败');
      }
      if (blockSize == 0) break;
      out.add(blockData);
      blockIndex++;
    }
    return out.takeBytes();
  }

  static Future<Uint8List> _hmacBlockKey(Uint8List hmacKeyBase, int blockIndex) async {
    final idxBytes = blockIndex < 0
        ? Uint8List.fromList(List.filled(8, 0xFF))
        : _u64LEBytes(blockIndex);
    return _sha512Bytes(Uint8List.fromList([...idxBytes, ...hmacKeyBase]));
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
      throw FormatException('不支持的 VariantDictionary 版本: 0x${version.toRadixString(16)}');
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

    Future<void> walkGroup(XmlElement groupEl, String? parentUuid, bool isRoot) async {
      final groupUuid = _extractUuid(groupEl);
      final groupName = groupEl.getElement('Name')?.innerText.trim() ?? '';
      final lowerName = groupName.toLowerCase();
      if (!isRoot && (lowerName == 'recycle bin' || lowerName == '回收站')) {
        return;
      }

      String? currentFolderUuid = parentUuid;
      if (!isRoot && groupName.isNotEmpty) {
        folders.add(KdbxParsedFolder(
          sourceUuid: groupUuid,
          name: groupName,
          parentSourceUuid: parentUuid,
        ));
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
            customFields.add(CustomField(
              id: _uuid.v4(),
              label: key,
              value: value,
              isProtected: isProtected,
              fieldType: isProtected ? 'password' : 'text',
            ));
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
          final text = isProt && v.innerText.isNotEmpty && protectedCipher != null
              ? await protectedCipher.unprotectBase64(v.innerText)
              : v.innerText;
          if (k == 'Password') hPwd = text;
        }
        if (hPwd.isNotEmpty) {
          history.add(PasswordHistoryEntry(
            password: hPwd,
            changedAt: _parseTime(
                  hEntry.getElement('Times')?.getElement('LastModificationTime')?.innerText,
                ) ??
                DateTime.now().toUtc(),
          ));
        }
      }
    }

    // 二进制附件 (<Binary><Key>name</Key><Value Ref="0"/></Binary>)
    final attachments = <KdbxAttachment>[];
    for (final binEl in entryEl.findElements('Binary')) {
      final name = p.basename((binEl.getElement('Key')?.innerText ?? 'attachment.bin').trim());
      final valEl = binEl.getElement('Value');
      final refId = valEl?.getAttribute('Ref');
      Uint8List? attBytes;
      if (refId != null && binaryPool.containsKey(refId)) {
        attBytes = binaryPool[refId];
      } else if (valEl != null && valEl.innerText.trim().isNotEmpty) {
        attBytes = base64Decode(valEl.innerText.replaceAll(RegExp(r'\s+'), ''));
      }
      if (attBytes != null && attBytes.isNotEmpty && attBytes.length <= maxAttachmentBytes) {
        attachments.add(KdbxAttachment(
          fileName: name.isNotEmpty ? name : 'attachment.bin',
          mimeType: _guessMime(name),
          bytes: attBytes,
        ));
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
    final createdAt = _parseTime(timesEl?.getElement('CreationTime')?.innerText) ?? now;
    final updatedAt =
        _parseTime(timesEl?.getElement('LastModificationTime')?.innerText) ?? createdAt;

    final itemType = (username.isEmpty && password.isEmpty && url.isEmpty && notes.isNotEmpty)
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
    final batch = <({
      VaultItem item,
      List<({String fileName, String mimeType, Uint8List bytes})> rawAttachments,
    })>[];

    for (final entry in database.entries) {
      if (skipDuplicates &&
          entry.payload.importSourceId != null &&
          existingSourceIds.contains(entry.payload.importSourceId!)) {
        skipped++;
        continue;
      }
      final rawAtts = entry.attachments
          .map((a) => (fileName: a.fileName, mimeType: a.mimeType, bytes: a.bytes))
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
        final secsSince0001 = ByteData.sublistView(bytes).getInt64(0, Endian.little);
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
      Uint8List.fromList((await _sha256.hash(input)).bytes);

  static Future<Uint8List> _sha512Bytes(Uint8List input) async =>
      Uint8List.fromList((await _sha512.hash(input)).bytes);

  static Future<Uint8List> _hmacSha256Bytes(Uint8List key, Uint8List msg) async =>
      Uint8List.fromList((await _hmacSha256.calculateMac(msg, secretKey: crypto.SecretKey(key))).bytes);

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
    final v = ByteData.sublistView(bytes, offset, offset + 2).getUint16(0, Endian.little);
    offset += 2;
    return v;
  }

  int readUint32LE() {
    if (remaining < 4) throw const FormatException('KDBX 数据意外截断');
    final v = ByteData.sublistView(bytes, offset, offset + 4).getUint32(0, Endian.little);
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
  _ProtectedStreamCipher._(this._salsa, this._chachaKey, this._chachaNonce);

  final _Salsa20Stream? _salsa;
  final Uint8List? _chachaKey;
  final Uint8List? _chachaNonce;
  int _chachaOffset = 0;

  static Future<_ProtectedStreamCipher?> create({
    required int streamId,
    required Uint8List? streamKey,
  }) async {
    if (streamKey == null || streamKey.isEmpty) return null;
    if (streamId == 2) {
      final key = Uint8List.fromList((await crypto.Sha256().hash(streamKey)).bytes);
      final iv = Uint8List.fromList(const [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A]);
      return _ProtectedStreamCipher._(_Salsa20Stream(key, iv), null, null);
    }
    if (streamId == 3) {
      final hash = Uint8List.fromList((await crypto.Sha512().hash(streamKey)).bytes);
      return _ProtectedStreamCipher._(null, hash.sublist(0, 32), hash.sublist(32, 44));
    }
    return null;
  }

  Future<String> unprotectBase64(String b64) async {
    final ct = base64Decode(b64.replaceAll(RegExp(r'\s+'), ''));
    if (ct.isEmpty) return '';
    if (_salsa != null) {
      final pt = _salsa.xorBytes(ct);
      return utf8.decode(pt);
    }
    if (_chachaKey != null && _chachaNonce != null) {
      final zeros = Uint8List(_chachaOffset + ct.length);
      final box = await crypto.Chacha20(macAlgorithm: crypto.MacAlgorithm.empty).encrypt(
        zeros,
        secretKey: crypto.SecretKey(_chachaKey),
        nonce: _chachaNonce,
      );
      final keystream = box.cipherText.sublist(_chachaOffset, _chachaOffset + ct.length);
      _chachaOffset += ct.length;
      final pt = Uint8List(ct.length);
      for (var i = 0; i < ct.length; i++) {
        pt[i] = ct[i] ^ keystream[i];
      }
      return utf8.decode(pt);
    }
    return b64;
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

  static int _rotl32(int v, int c) => ((v << c) & 0xFFFFFFFF) | ((v & 0xFFFFFFFF) >>> (32 - c));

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
