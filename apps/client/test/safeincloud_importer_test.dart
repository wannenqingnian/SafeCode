import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/crypto/crypto_models.dart';
import 'package:safecode/core/importers/safeincloud/sic_db_codec.dart';
import 'package:safecode/core/importers/safeincloud/sic_importer_service.dart';
import 'package:safecode/core/importers/safeincloud/sic_models.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

void main() {
  setUpAll(() {
    sqfliteFfiInit();
  });

  // 虚构测试样本 XML（含卡片、标签、TOTP、历史密码、Base64 附件含路径穿越测试、未知自定义字段）
  const sampleXml = '''<?xml version="1.0" encoding="UTF-8"?>
<database>
  <label id="lbl-1" name="工作"/>
  <label id="lbl-2" name="金融"/>
  <card title="Example Portal" uuid="sic-card-001" star="true" color="blue" symbol="web" time_stamp="1710000000000">
    <field name="Login" type="login">alice.demo@example.invalid</field>
    <field name="Password" type="password">FictionalPass#2026!</field>
    <field name="Website" type="website">https://portal.example.invalid</field>
    <field name="OTP" type="one_time_password">JBSWY3DPEHPK3PXP</field>
    <field name="WeirdCustom" type="future_exotic_type">lossless_value_99</field>
    <notes>Demo note line 1</notes>
    <label_id>lbl-1</label_id>
    <file name="../../evil/secret_doc.txt"><data>SGVsbG8gU2FmZUluQ2xvdWQ=</data></file>
    <history>
      <revision date="2025-01-01T00:00:00Z">
        <field name="password" type="password">OldFictionalPass_2025</field>
      </revision>
    </history>
  </card>
  <card title="Demo Visa Card" uuid="sic-card-002" star="false">
    <field name="Number" type="number">4111-1111-1111-1111</field>
    <field name="PIN" type="pin">1234</field>
    <label_id>lbl-2</label_id>
  </card>
</database>''';

  test('SafeInCloud native .db end-to-end decrypt, lossless mapping, attachment sanitization, duplicate & rollback',
      () async {
    final tempDir = await Directory.systemTemp.createTemp('sic_test_');
    final dbPath = p.join(tempDir.path, 'vault.db');
    final crypto = DartCryptoEngine();
    final db = VaultDatabase(
      customPath: dbPath,
      databaseFactoryOverride: databaseFactoryFfi,
    );
    final repo = VaultRepository(database: db, crypto: crypto);
    final importer = SicImporterService(repo);

    try {
      await repo.initializeNewVault(
        masterPassword: 'SafeCodeMaster#2026',
        kdfParamsOverride: KdfParams(
          memoryKiB: 1024,
          iterations: 1,
          parallelism: 1,
          salt: crypto.generateRandomBytes(32),
        ),
        enforceMinKdfParams: false,
      );
      final vaultId = repo.defaultVault!.id;

      // 1. 构造真实二进制格式的 SafeInCloud.db 虚构样本
      final nativeDbBytes = await SicDbCodec.encodeNativeDbForTest(
        xmlContent: sampleXml,
        masterPassword: 'SicMasterPass#2026',
      );

      // 2. 格式与版本探测
      final header = importer.inspectFile(nativeDbBytes, fileName: 'SafeInCloud(work).db');
      expect(header.format, SicFileFormat.nativeDb);
      expect(header.magic, 1285);
      expect(header.schemaVersion, 1);
      expect(header.isVerifiedVersion, isTrue);

      // 3. 错误密码必须拒绝
      await expectLater(
        importer.parseFile(
          bytes: nativeDbBytes,
          masterPassword: 'WrongSicPassword',
        ),
        throwsA(
          isA<SicImportException>().having(
            (e) => e.code,
            'code',
            SicImportErrorCode.invalidPassword,
          ),
        ),
      );

      // 4. 正确密码本地解密与解析
      final parsed = await importer.parseFile(
        bytes: nativeDbBytes,
        masterPassword: 'SicMasterPass#2026',
      );
      expect(parsed.cards.length, 2);
      final first = parsed.cards.first;
      expect(first.title, 'Example Portal');
      expect(first.isFavorite, isTrue);
      expect(first.payload.totpUri, 'JBSWY3DPEHPK3PXP');
      expect(first.payload.tags, contains('工作'));
      expect(first.payload.passwordHistory.length, 1);
      // 未知字段无损保留
      expect(first.payload.extraFields.values, contains('lossless_value_99'));
      expect(first.unmappedFieldNames, isNotEmpty);
      // 附件路径穿越清洗
      expect(first.attachments.single.fileName, 'secret_doc.txt');

      // 5. 测试中途取消原子回滚（导入前库为 0 条，取消后仍为 0 条）
      await expectLater(
        importer.executeImport(
          targetVaultId: vaultId,
          parsed: parsed,
          selectedSourceUuids: parsed.cards.map((c) => c.sourceUuid).toSet(),
          duplicateStrategy: DuplicateStrategy.skip,
          isCancelled: () => true,
        ),
        throwsA(isA<ImportCancelledException>()),
      );
      expect(repo.listItems().length, 0);

      // 6. 正式执行导入并校验迁移报告与加密附件读取
      final report = await importer.executeImport(
        targetVaultId: vaultId,
        parsed: parsed,
        selectedSourceUuids: parsed.cards.map((c) => c.sourceUuid).toSet(),
        duplicateStrategy: DuplicateStrategy.skip,
      );
      expect(report.importedCount, 2);
      expect(report.attachmentCount, 1);
      expect(report.totpCount, 1);
      expect(report.historyCount, 1);
      expect(report.preservedUnknownFields, isNotEmpty);

      final importedPortal = repo.listItems(query: 'Example Portal').single;
      final attBytes = await repo.readAttachmentBytes(
        importedPortal.payload.attachments.single.id,
      );
      expect(utf8.decode(attBytes), 'Hello SafeInCloud');

      // 7. 再次导入应触发重复检测并按 skip 跳过
      final report2 = await importer.executeImport(
        targetVaultId: vaultId,
        parsed: parsed,
        selectedSourceUuids: parsed.cards.map((c) => c.sourceUuid).toSet(),
        duplicateStrategy: DuplicateStrategy.skip,
      );
      expect(report2.skippedCount, 2);
      expect(report2.importedCount, 0);
    } finally {
      repo.lock();
      await db.close();
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    }
  });

  test('SafeInCloud security defenses: XXE blocked, unsupported version rejected, zlib bomb blocked, CSV fallback works',
      () async {
    final tempDir = await Directory.systemTemp.createTemp('sic_sec_');
    final db = VaultDatabase(
      customPath: p.join(tempDir.path, 'v.db'),
      databaseFactoryOverride: databaseFactoryFfi,
    );
    final repo = VaultRepository(database: db, crypto: DartCryptoEngine());
    final importer = SicImporterService(repo);

    try {
      // 1. XXE 拦截
      const xxeXml =
          '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><database><card title="&xxe;"/></database>';
      await expectLater(
        importer.parseFile(
          bytes: Uint8List.fromList(utf8.encode(xxeXml)),
          fileName: 'evil.xml',
        ),
        throwsA(
          isA<SicImportException>()
              .having((e) => e.code, 'code', SicImportErrorCode.xxeBlocked),
        ),
      );

      // 2. 未验证版本 (sver = 99) 拒绝并提示 XML/CSV 备用方案
      final unknownVerDb = await SicDbCodec.encodeNativeDbForTest(
        xmlContent: '<database/>',
        masterPassword: 'Pass123!',
        schemaVersion: 99,
      );
      await expectLater(
        importer.parseFile(bytes: unknownVerDb, masterPassword: 'Pass123!'),
        throwsA(
          isA<SicImportException>().having(
            (e) => e.code,
            'code',
            SicImportErrorCode.unsupportedVersion,
          ),
        ),
      );

      // 3. 压缩炸弹防护（设置极小解压上限 64 字节验证拦截）
      final bombDb = await SicDbCodec.encodeNativeDbForTest(
        xmlContent: '<database>${"A" * 5000}</database>',
        masterPassword: 'Pass123!',
      );
      await expectLater(
        importer.parseFile(
          bytes: bombDb,
          masterPassword: 'Pass123!',
          maxDecompressedBytes: 64,
        ),
        throwsA(
          isA<SicImportException>().having(
            (e) => e.code,
            'code',
            SicImportErrorCode.decompressionLimitExceeded,
          ),
        ),
      );

      // 4. CSV 备用导入验证
      const csv = 'Title,Login,Password,Website,Labels,ExtraCol\n'
          'DemoMail,bob@example.invalid,PassCsv#1,https://mail.example.invalid,Personal,CustomVal\n';
      final parsedCsv = await importer.parseFile(
        bytes: Uint8List.fromList(utf8.encode(csv)),
        fileName: 'export.csv',
      );
      expect(parsedCsv.cards.length, 1);
      expect(parsedCsv.cards.first.payload.extraFields['ExtraCol'], 'CustomVal');
    } finally {
      await db.close();
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    }
  });
}
