import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/crypto/crypto_models.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

void main() {
  setUpAll(() {
    sqfliteFfiInit();
  });

  test('Editor draft can only be restored after unlock and is consumed once', () async {
    final db = VaultDatabase(
      customPath: ':memory:',
      databaseFactoryOverride: databaseFactoryFfi,
    );
    final crypto = DartCryptoEngine();
    final repo = VaultRepository(database: db, crypto: crypto);
    addTearDown(db.close);

    const password = 'unused-test-master-password';
    await repo.initializeNewVault(
      masterPassword: password,
      kdfParamsOverride: KdfParams(
        memoryKiB: 1024,
        iterations: 1,
        parallelism: 1,
        salt: crypto.generateRandomBytes(32),
      ),
      enforceMinKdfParams: false,
    );
    final draft = {
      'title': '',
      'fields': [
        {'label': '密码', 'value': 'temporary-test-draft'},
        {'label': '账号', 'value': ''},
      ],
    };
    repo.preserveEditorDraft(draft);
    repo.lock();
    expect(await repo.takeEditorDraft(), isNull);
    await repo.unlock(password, enforceMinKdfParams: false);
    final restored = await Future.wait([
      repo.takeEditorDraft(),
      repo.takeEditorDraft(),
    ]);
    expect(restored.whereType<Map>().single, draft);

    repo.preserveEditorDraft(draft);
    await repo.eraseAllLocalData();
    expect(await repo.takeEditorDraft(), isNull);
  });

  test('Zero-knowledge SQLite vault full lifecycle and no-plaintext-on-disk',
      () async {
    final tempDir = await Directory.systemTemp.createTemp('safecode_test_');
    final dbPath = p.join(tempDir.path, 'vault.db');
    final crypto = DartCryptoEngine();
    final db = VaultDatabase(
      customPath: dbPath,
      databaseFactoryOverride: databaseFactoryFfi,
    );
    final repo = VaultRepository(database: db, crypto: crypto);

    try {
      expect(await repo.isInitialized(), isFalse);

      // 测试环境使用低开销 KDF 参数加速验证
      final fastKdf = KdfParams(
        memoryKiB: 1024,
        iterations: 1,
        parallelism: 1,
        salt: crypto.generateRandomBytes(32),
      );

      final recoveryCode = await repo.initializeNewVault(
        masterPassword: 'TestMasterPassword#2026',
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );
      expect(recoveryCode.isNotEmpty, isTrue);
      expect(await repo.isInitialized(), isTrue);
      expect(repo.isUnlocked, isTrue);

      const secretPassword = 'UltraSecretAccountPassword_9988!';
      const secretTitle = 'DemoBankExampleAccount';

      final created = await repo.createItem(
        type: VaultItemType.websiteLogin,
        payload: const VaultItemPayload(
          title: secretTitle,
          username: 'demo_user@example.invalid',
          password: secretPassword,
          urls: ['https://example.invalid'],
          tags: ['finance'],
        ),
      );

      // 更新密码应自动记录密码历史
      await repo.upsertItem(
        created.copyWith(
          payload: created.payload.copyWith(password: 'RotatedPassword_2026!'),
        ),
      );

      // 验证磁盘 SQLite 文件中绝不包含任何明文密码或明文标题
      final rawBytes = await File(dbPath).readAsBytes();
      final rawLatin1 = String.fromCharCodes(rawBytes);
      expect(rawLatin1.contains(secretPassword), isFalse);
      expect(rawLatin1.contains('RotatedPassword_2026!'), isFalse);
      expect(rawLatin1.contains(secretTitle), isFalse);
      expect(rawLatin1.contains('TestMasterPassword#2026'), isFalse);

      // 锁定后拒绝错误主密码
      repo.lock();
      expect(repo.isUnlocked, isFalse);

      await expectLater(
        repo.unlock('WrongPassword123!', enforceMinKdfParams: false),
        throwsA(
          isA<SafeCodeCryptoException>()
              .having((e) => e.code, 'code', CryptoErrorCode.invalidPassword),
        ),
      );

      // 正确主密码重新解锁并验证完整还原（含历史记录）
      await repo.unlock('TestMasterPassword#2026', enforceMinKdfParams: false);
      expect(repo.isUnlocked, isTrue);

      final items = repo.listItems(query: 'DemoBank');
      expect(items.length, 1);
      expect(items.first.payload.password, 'RotatedPassword_2026!');
      expect(items.first.payload.passwordHistory.length, 2);
      expect(
        items.first.payload.passwordHistory.map((h) => h.password),
        containsAll(['RotatedPassword_2026!', secretPassword]),
      );

      // 记住上次登录方式
      expect(await repo.getPreferredUnlockMethod(), 'password');
      await repo.setPreferredUnlockMethod('biometric');
      expect(await repo.getPreferredUnlockMethod(), 'biometric');
      await repo.recordItemViewed(created.id);
      final startup = await repo.readStartupMetadata();
      expect(startup.initialized, isTrue);
      expect(startup.preferredMethod, 'biometric');
      expect(startup.quickUnlockIdentity, await repo.quickUnlockIdentity());
      expect(startup.quickUnlockIdentity, isNotNull);
      expect(startup.recentlyViewedIds, [created.id]);

      // 软删除 -> 回收站 -> 恢复 -> 永久删除
      await repo.softDeleteItem(created.id);
      expect(repo.listItems().length, 0);
      expect(repo.listItems(onlyDeleted: true).length, 1);

      await repo.restoreItem(created.id);
      expect(repo.listItems().length, 1);

      await repo.permanentlyDeleteItem(created.id);
      expect(repo.listItems().length, 0);

      // 验证 v2 表结构：items 表不包含明文 item_type / is_favorite / folder_id / deleted_at 列
      final rawDb = await db.open();
      final columns = (await rawDb.rawQuery('PRAGMA table_info(items);'))
          .map((r) => r['name'] as String)
          .toSet();
      expect(columns.contains('item_type'), isFalse);
      expect(columns.contains('is_favorite'), isFalse);
      expect(columns.contains('folder_id'), isFalse);
      expect(columns.contains('deleted_at'), isFalse);

      // 验证单条密文损坏容错：损坏 1 条记录不阻断其余记录解锁
      final healthy = await repo.createItem(
        type: VaultItemType.websiteLogin,
        payload: const VaultItemPayload(title: 'HealthyItem'),
      );
      final corrupted = await repo.createItem(
        type: VaultItemType.secureNote,
        payload: const VaultItemPayload(title: 'CorruptedItem'),
      );
      await rawDb.update(
        'items',
        {'encrypted_payload': '{"v":1,"alg":"xchacha20-poly1305","n":"AAAA","c":"AAAA","t":"AAAA"}'},
        where: 'id = ?',
        whereArgs: [corrupted.id],
      );

      repo.lock();
      await repo.unlock('TestMasterPassword#2026', enforceMinKdfParams: false);
      expect(repo.listItems().map((e) => e.id), equals([healthy.id]));
      expect(repo.corruptedItemIds, equals([corrupted.id]));
    } finally {
      repo.lock();
      await db.close();
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    }
  });
}
