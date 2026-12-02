import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:cryptography/cryptography.dart' as crypto;
import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/crypto/crypto_models.dart';
import 'package:safecode/core/importers/keepass/kdbx_importer.dart';
import 'package:safecode/core/importers/onepassword/onepux_importer.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

void main() {
  setUpAll(() {
    sqfliteFfiInit();
  });

  Future<VaultRepository> createUnlockedRepo() async {
    final db = VaultDatabase(
      customPath: inMemoryDatabasePath,
      databaseFactoryOverride: databaseFactoryFfi,
    );
    addTearDown(db.close);
    final engine = DartCryptoEngine();
    final repo = VaultRepository(database: db, crypto: engine);
    await repo.initializeNewVault(
      masterPassword: 'MigrationMaster!2026',
      kdfParamsOverride: KdfParams(
        memoryKiB: 1024,
        iterations: 1,
        parallelism: 1,
        salt: engine.generateRandomBytes(32),
      ),
      enforceMinKdfParams: false,
    );
    return repo;
  }

  test('1Password .1pux lossless import restores multi-vaults, card, identity, TOTP, and exact attachment bytes', () async {
    final repo = await createUnlockedRepo();
    final certBytes = Uint8List.fromList(List.generate(256, (i) => (i * 7) & 0xFF));

    final exportJson = {
      'accounts': [
        {
          'attrs': {'accountName': 'Personal', 'uuid': 'acc-1'},
          'vaults': [
            {
              'attrs': {'uuid': 'v-work', 'name': 'Work Vault', 'type': 'U'},
              'items': [
                {
                  'uuid': 'item-login-1',
                  'favIndex': 1,
                  'createdAt': 1700000000,
                  'updatedAt': 1700000500,
                  'state': 'active',
                  'categoryUuid': '001',
                  'overview': {
                    'title': 'GitHub Enterprise',
                    'url': 'https://github.example.com',
                    'tags': ['Dev', 'Prod'],
                  },
                  'details': {
                    'loginFields': [
                      {'value': 'alice@corp.com', 'designation': 'username', 'fieldType': 'T'},
                      {'value': 'SuperSecret!99', 'designation': 'password', 'fieldType': 'P'},
                    ],
                    'notesPlain': 'Corp SSO backup login',
                    'passwordHistory': [
                      {'value': 'OlderPass!88', 'time': 1690000000},
                    ],
                    'sections': [
                      {
                        'title': '2FA & Certs',
                        'fields': [
                          {
                            'title': 'one-time password',
                            'value': {
                              'totp': 'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP',
                            },
                          },
                          {
                            'title': 'client cert',
                            'value': {
                              'file': {
                                'documentId': 'doc-cert-1',
                                'fileName': 'client-cert.pem',
                              },
                            },
                          },
                        ],
                      },
                    ],
                  },
                },
                {
                  'uuid': 'item-card-1',
                  'categoryUuid': '002',
                  'state': 'active',
                  'overview': {'title': 'Corporate Visa'},
                  'details': {
                    'sections': [
                      {
                        'title': 'Card',
                        'fields': [
                          {'id': 'cardholder', 'title': 'cardholder', 'value': {'string': 'ALICE CHEN'}},
                          {'id': 'ccnum', 'title': 'number', 'value': {'creditCardNumber': '4111111111111111'}},
                          {'id': 'expiry', 'title': 'expiry', 'value': {'monthYear': 202908}},
                          {'id': 'cvv', 'title': 'cvv', 'value': {'concealed': '987'}},
                        ],
                      },
                    ],
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    final archive = Archive()
      ..addFile(ArchiveFile.bytes('export.data', utf8.encode(jsonEncode(exportJson))))
      ..addFile(ArchiveFile.bytes('files/doc-cert-1__client-cert.pem', certBytes));
    final zipBytes = Uint8List.fromList(ZipEncoder().encode(archive));

    final parsed = OnePuxImporter.parseBytes(zipBytes);
    expect(parsed.vaultNames, ['Work Vault']);
    expect(parsed.items.length, 2);
    expect(parsed.totalAttachments, 1);

    final importer = OnePuxImporter(repo);
    final report = await importer.executeImport(
      archive: parsed,
      fallbackVaultId: repo.defaultVault!.id,
    );
    expect(report.vaultsCreated, 1);
    expect(report.itemsImported, 2);
    expect(report.attachmentsImported, 1);

    final workVault = repo.vaults.firstWhere((v) => v.name == 'Work Vault');
    final items = repo.listAllItems(vaultId: workVault.id);
    expect(items.length, 2);

    final login = items.firstWhere((i) => i.type == VaultItemType.websiteLogin);
    expect(login.payload.username, 'alice@corp.com');
    expect(login.payload.password, 'SuperSecret!99');
    expect(login.payload.totpUri, contains('JBSWY3DPEHPK3PXP'));
    expect(login.payload.passwordHistory.length, 1);
    expect(login.payload.attachments.length, 1);
    final restoredCert = await repo.readAttachmentBytes(login.payload.attachments.first.id);
    expect(restoredCert, certBytes);

    final card = items.firstWhere((i) => i.type == VaultItemType.bankCard);
    expect(card.payload.extraFields['cardNumber'], '4111111111111111');
    expect(card.payload.extraFields['expiry'], '08/29');
    expect(card.payload.extraFields['cvv'], '987');

    // 二次导入跳过重复条目
    final second = await importer.executeImport(
      archive: parsed,
      fallbackVaultId: repo.defaultVault!.id,
    );
    expect(second.itemsImported, 0);
    expect(second.itemsSkipped, 2);
  });

  test('KeePass 3.1 decrypts consecutive Salsa20 fields across a block boundary', () async {
    const password = 'synthetic KDBX3 fixture';
    final parsed = await KdbxImporter.parseBytes(
      fileBytes: await _buildKdbx3Fixture(password),
      masterPassword: password,
    );
    expect(parsed.majorVersion, 3);
    expect(parsed.entries.single.payload.password,
      'first protected field crosses a block boundary deliberately: 123456789');
    expect(parsed.entries.single.payload.notes, 'second protected field 中文');
    await expectLater(
      KdbxImporter.parseBytes(
        fileBytes: await _buildKdbx3Fixture(password, corruptHash: true),
        masterPassword: password,
      ),
      throwsA(isA<FormatException>().having((error) => error.message, 'message', contains('SHA-256'))),
    );
  });

  test('KeePass .kdbx 4.x (Argon2id + ChaCha20 + Inner Header binary + nested folders + keyfile) lossless import', () async {
    final repo = await createUnlockedRepo();
    const password = 'Kdbx4MasterPassword!';
    final keyFileBytes = Uint8List.fromList(List.generate(32, (i) => i + 11));
    final attachmentBytes = Uint8List.fromList(utf8.encode('SSH-KEY-ATTACHMENT-BINARY-PAYLOAD'));

    final kdbxBytes = await _buildKdbx4Fixture(
      password: password,
      keyFileBytes: keyFileBytes,
      attachmentBytes: attachmentBytes,
    );

    // 错密码被 HMAC 拦截
    await expectLater(
      KdbxImporter.parseBytes(
        fileBytes: kdbxBytes,
        masterPassword: 'WrongPassword',
        keyFileBytes: keyFileBytes,
      ),
      throwsFormatException,
    );

    // 正确主密码 + 密钥文件完整解密并还原
    final parsed = await KdbxImporter.parseBytes(
      fileBytes: kdbxBytes,
      masterPassword: password,
      keyFileBytes: keyFileBytes,
    );
    expect(parsed.majorVersion, 4);
    expect(parsed.databaseName, 'MyKeePass4');
    expect(parsed.folders.length, 2);
    expect(parsed.entries.length, 1);
    expect(parsed.totalAttachments, 1);

    final importer = KdbxImporter(repo);
    final report = await importer.executeImport(
      database: parsed,
      targetVaultId: repo.defaultVault!.id,
    );
    expect(report.foldersCreated, 2);
    expect(report.itemsImported, 1);
    expect(report.attachmentsImported, 1);

    final folders = repo.listFolders(vaultId: repo.defaultVault!.id);
    final parent = folders.firstWhere((f) => f.name == 'Engineering');
    final child = folders.firstWhere((f) => f.name == 'Production');
    expect(child.parentId, parent.id);

    final imported = repo.listAllItems(vaultId: repo.defaultVault!.id).single;
    expect(imported.folderId, child.id);
    expect(imported.payload.title, 'Prod Bastion');
    expect(imported.payload.username, 'ops-admin');
    expect(imported.payload.password, 'ProtectedChaCha20!Pass');
    expect(imported.payload.totpUri, contains('JBSWY3DPEHPK3PXP'));
    expect(imported.payload.attachments.length, 1);
    final restoredAtt = await repo.readAttachmentBytes(imported.payload.attachments.first.id);
    expect(restoredAtt, attachmentBytes);
  });
}

Future<Uint8List> _buildKdbx3Fixture(String password, {bool corruptHash = false}) async {
  Uint8List le(int value, int size) {
    final bytes = ByteData(size);
    switch (size) {
      case 2:
        bytes.setUint16(0, value, Endian.little);
      case 4:
        bytes.setUint32(0, value, Endian.little);
      case 8:
        bytes.setUint64(0, value, Endian.little);
    }
    return bytes.buffer.asUint8List();
  }
  List<int> field(int id, List<int> value) => [id, ...le(value.length, 2), ...value];
  final masterSeed = List<int>.filled(32, 11);
  final transformSeed = List<int>.filled(32, 12);
  final iv = Uint8List(16)..fillRange(0, 16, 13);
  final start = List<int>.filled(32, 14);
  final sha = crypto.Sha256();
  final aes = crypto.AesCbc.with256bits(macAlgorithm: crypto.MacAlgorithm.empty);
  final pw = (await sha.hash(utf8.encode(password))).bytes;
  final composite = (await sha.hash(pw)).bytes;
  // A single AES-KDF round, using the first block of zero-IV CBC as ECB.
  final blocks = <int>[];
  for (final offset in [0, 16]) {
    final box = await aes.encrypt(
      composite.sublist(offset, offset + 16),
      secretKey: crypto.SecretKey(transformSeed), nonce: Uint8List(16),
    );
    blocks.addAll(box.cipherText.take(16));
  }
  final transformed = (await sha.hash(blocks)).bytes;
  final key = (await sha.hash([...masterSeed, ...transformed])).bytes;
  // Fixed ciphertext from a separate Salsa20 implementation checked against
  // the RustCrypto Salsa20 example. The Notes field begins at byte 70.
  final xml = utf8.encode('''
<KeePassFile><Root><Group><Name>Root</Name><Entry>
<String><Key>Title</Key><Value>Fixture</Value></String>
<String><Key>Password</Key><Value Protected="True">n9fHWhaj+l5T9kKtmfX2U0EY8pPLxg6WNuw5s16G/T1/SR4VhKTdXzYTa2ZfZJFWomaY3eYerXx8dNsMOX2UnYpc9N7eWA==</Value></String>
<String><Key>Notes</Key><Value Protected="True">g/Q8dqR6I+FOGy524qsuvqOmJzmR53tWNS0e454=</Value></String>
</Entry></Group></Root></KeePassFile>''');
  final digest = Uint8List.fromList((await sha.hash(xml)).bytes);
  if (corruptHash) digest[0] ^= 1;
  final body = await aes.encrypt([
    ...start, ...le(0, 4), ...digest, ...le(xml.length, 4), ...xml,
    ...le(1, 4), ...Uint8List(32), ...le(0, 4),
  ], secretKey: crypto.SecretKey(key), nonce: iv);
  return Uint8List.fromList([
    ...le(0x9aa2d903, 4), ...le(0xb54bfb67, 4), ...le(1, 2), ...le(3, 2),
    ...field(3, le(0, 4)), ...field(4, masterSeed), ...field(5, transformSeed),
    ...field(6, le(1, 8)), ...field(7, iv), ...field(8, List.generate(32, (i) => i)),
    ...field(9, start), ...field(10, le(2, 4)), ...field(0, [13, 10, 13, 10]),
    ...body.cipherText,
  ]);
}

Future<Uint8List> _buildKdbx4Fixture({
  required String password,
  required Uint8List keyFileBytes,
  required Uint8List attachmentBytes,
}) async {
  final sha256 = crypto.Sha256();
  final sha512 = crypto.Sha512();
  final hmacSha256 = crypto.Hmac.sha256();

  Uint8List u16(int v) => (ByteData(2)..setUint16(0, v, Endian.little)).buffer.asUint8List();
  Uint8List u32(int v) => (ByteData(4)..setUint32(0, v, Endian.little)).buffer.asUint8List();
  Uint8List u64(int v) => (ByteData(8)..setUint64(0, v, Endian.little)).buffer.asUint8List();

  final masterSeed = Uint8List.fromList(List.generate(32, (i) => (i * 3 + 1) & 0xFF));
  final kdfSalt = Uint8List.fromList(List.generate(32, (i) => (i * 5 + 7) & 0xFF));
  final iv = Uint8List.fromList(List.generate(12, (i) => (i * 11 + 3) & 0xFF));
  final innerStreamKey = Uint8List.fromList(List.generate(32, (i) => (i * 13 + 9) & 0xFF));

  // Build VariantDictionary for Argon2id
  final vd = BytesBuilder()
    ..add(u16(0x0100));
  void addVd(int type, String name, Uint8List val) {
    final nb = utf8.encode(name);
    vd.addByte(type);
    vd.add(u32(nb.length));
    vd.add(nb);
    vd.add(u32(val.length));
    vd.add(val);
  }
  addVd(0x42, r'$UUID', Uint8List.fromList(const [
    0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73,
    0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6,
  ]));
  addVd(0x42, 'S', kdfSalt);
  addVd(0x04, 'P', u32(1));
  addVd(0x05, 'M', u64(1024 * 1024)); // 1 MiB
  addVd(0x05, 'I', u64(1));
  addVd(0x04, 'V', u32(0x13));
  vd.addByte(0);
  final kdfDictBytes = vd.toBytes();

  // Outer Header
  final header = BytesBuilder()
    ..add(u32(0x9AA2D903))
    ..add(u32(0xB54BFB67))
    ..add(u16(0)) // minor
    ..add(u16(4)); // major
  void addHdr(int id, Uint8List val) {
    header.addByte(id);
    header.add(u32(val.length));
    header.add(val);
  }
  // ChaCha20 cipher UUID
  addHdr(2, Uint8List.fromList(const [
    0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5,
    0xA5, 0x24, 0x33, 0x9A, 0x31, 0xDB, 0xB5, 0x9A,
  ]));
  addHdr(3, u32(1)); // GZip compressed
  addHdr(4, masterSeed);
  addHdr(7, iv);
  addHdr(11, kdfDictBytes);
  addHdr(0, Uint8List.fromList([0x0D, 0x0A, 0x0D, 0x0A]));
  final outerHeaderBytes = header.toBytes();

  // Derive keys
  final pwdHash = (await sha256.hash(utf8.encode(password))).bytes;
  final composite = (await sha256.hash([...pwdHash, ...keyFileBytes])).bytes;
  final argon = crypto.Argon2id(memory: 1024, parallelism: 1, iterations: 1, hashLength: 32);
  final transformed = await (await argon.deriveKey(
    secretKey: crypto.SecretKey(composite),
    nonce: kdfSalt,
  )).extractBytes();
  final masterKey = (await sha256.hash([...masterSeed, ...transformed])).bytes;
  final hmacKeyBase = (await sha512.hash([...masterSeed, ...transformed, 0x01])).bytes;

  // Protected password using ChaCha20 inner stream
  final streamHash = (await sha512.hash(innerStreamKey)).bytes;
  final chacha = crypto.Chacha20(macAlgorithm: crypto.MacAlgorithm.empty);
  final protBox = await chacha.encrypt(
    utf8.encode('ProtectedChaCha20!Pass'),
    secretKey: crypto.SecretKey(streamHash.sublist(0, 32)),
    nonce: streamHash.sublist(32, 44),
  );
  final protPwdB64 = base64Encode(protBox.cipherText);

  final xml = '''<?xml version="1.0" encoding="utf-8"?>
<KeePassFile>
  <Meta><DatabaseName>MyKeePass4</DatabaseName></Meta>
  <Root>
    <Group>
      <UUID>${base64Encode(List.filled(16, 1))}</UUID>
      <Name>Root</Name>
      <Group>
        <UUID>${base64Encode(List.filled(16, 2))}</UUID>
        <Name>Engineering</Name>
        <Group>
          <UUID>${base64Encode(List.filled(16, 3))}</UUID>
          <Name>Production</Name>
          <Entry>
            <UUID>${base64Encode(List.filled(16, 4))}</UUID>
            <String><Key>Title</Key><Value>Prod Bastion</Value></String>
            <String><Key>UserName</Key><Value>ops-admin</Value></String>
            <String><Key>Password</Key><Value Protected="True">$protPwdB64</Value></String>
            <String><Key>URL</Key><Value>https://bastion.example.com</Value></String>
            <String><Key>TimeOtp-Secret-Base32</Key><Value>JBSWY3DPEHPK3PXP</Value></String>
            <Binary><Key>bastion.key</Key><Value Ref="0"/></Binary>
          </Entry>
        </Group>
      </Group>
    </Group>
  </Root>
</KeePassFile>''';

  // Inner Header + XML -> GZip -> ChaCha20 encrypt -> HMAC Block Stream
  final inner = BytesBuilder();
  void addInner(int id, Uint8List val) {
    inner.addByte(id);
    inner.add(u32(val.length));
    inner.add(val);
  }
  addInner(1, u32(3)); // ChaCha20 protected stream
  addInner(2, innerStreamKey);
  addInner(3, Uint8List.fromList([0x00, ...attachmentBytes]));
  addInner(0, Uint8List(0));
  inner.add(utf8.encode(xml));

  final compressed = Uint8List.fromList(const GZipEncoder().encode(inner.toBytes()));
  final encBox = await chacha.encrypt(
    compressed,
    secretKey: crypto.SecretKey(masterKey),
    nonce: iv,
  );
  final cipherPayload = Uint8List.fromList(encBox.cipherText);

  final headerSha = (await sha256.hash(outerHeaderBytes)).bytes;
  final headerHmacKey = (await sha512.hash([...List.filled(8, 0xFF), ...hmacKeyBase])).bytes;
  final headerHmac = (await hmacSha256.calculateMac(
    outerHeaderBytes,
    secretKey: crypto.SecretKey(headerHmacKey),
  )).bytes;

  final block0Key = (await sha512.hash([...u64(0), ...hmacKeyBase])).bytes;
  final block0Hmac = (await hmacSha256.calculateMac(
    [...u64(0), ...u32(cipherPayload.length), ...cipherPayload],
    secretKey: crypto.SecretKey(block0Key),
  )).bytes;

  final block1Key = (await sha512.hash([...u64(1), ...hmacKeyBase])).bytes;
  final block1Hmac = (await hmacSha256.calculateMac(
    [...u64(1), ...u32(0)],
    secretKey: crypto.SecretKey(block1Key),
  )).bytes;

  return (BytesBuilder()
        ..add(outerHeaderBytes)
        ..add(headerSha)
        ..add(headerHmac)
        ..add(block0Hmac)
        ..add(u32(cipherPayload.length))
        ..add(cipherPayload)
        ..add(block1Hmac)
        ..add(u32(0)))
      .toBytes();
}
