import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as crypto;
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/crypto/crypto_models.dart';
import 'package:safecode/core/importers/general_importer_exporter.dart';
import 'package:safecode/core/security/security_center_service.dart';
import 'package:safecode/core/sync/cloud_oauth_service.dart';
import 'package:safecode/core/sync/cloud_sync_engine.dart';
import 'package:safecode/core/sync/sync_client.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

void main() {
  setUpAll(() {
    sqfliteFfiInit();
  });

  test('Multi-vault, folders, tags, password rotation, recovery key, and encrypted .safecode.bak backup/restore',
      () async {
    final tempDir = await Directory.systemTemp.createTemp('feat_test_');
    final db = VaultDatabase(
      customPath: p.join(tempDir.path, 'vault.db'),
      databaseFactoryOverride: databaseFactoryFfi,
    );
    final crypto = DartCryptoEngine();
    final repo = VaultRepository(database: db, crypto: crypto);
    final fastKdf = KdfParams(
      memoryKiB: 1024,
      iterations: 1,
      parallelism: 1,
      salt: crypto.generateRandomBytes(32),
    );

    try {
      final recoveryCode = await repo.initializeNewVault(
        masterPassword: 'InitialMaster#2026',
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );

      // 多保险库与文件夹
      final workVault = await repo.createVault('工作保险库');
      expect(repo.vaults.length, 2);
      final folder = await repo.createFolder(vaultId: workVault.id, name: '服务器');
      await repo.createItem(
        vaultId: workVault.id,
        folderId: folder.id,
        type: VaultItemType.sshKey,
        payload: const VaultItemPayload(
          title: 'Prod Bastion',
          username: 'ops',
          password: 'SshKeyPassphrase#2026!',
          tags: ['infra', 'prod'],
        ),
      );
      expect(repo.listTagCounts()['infra'], 1);
      await repo.renameTag('infra', 'devops');
      expect(repo.listTagCounts()['devops'], 1);

      // 修改主密码
      await repo.changeMasterPassword(
        currentPassword: 'InitialMaster#2026',
        newPassword: 'RotatedMaster#2027',
        enforceMinKdfParams: false,
      );
      repo.lock();
      await repo.unlock('RotatedMaster#2027', enforceMinKdfParams: false);
      expect(repo.listItems(query: 'Bastion').length, 1);

      // 256-bit 恢复码重置主密码
      repo.lock();
      await repo.recoverWithRecoveryKey(
        recoveryCode: recoveryCode,
        newMasterPassword: 'RecoveredMaster#2028',
        enforceMinKdfParams: false,
      );
      expect(repo.isUnlocked, isTrue);

      // 重新生成恢复密钥：旧恢复密钥失效，新恢复密钥可用
      await expectLater(
        () => repo.regenerateRecoveryKey(
          currentPassword: 'WrongPassword!',
          enforceMinKdfParams: false,
        ),
        throwsA(isA<SafeCodeCryptoException>()),
      );
      final rotatedRecoveryCode = await repo.regenerateRecoveryKey(
        currentPassword: 'RecoveredMaster#2028',
        enforceMinKdfParams: false,
      );
      expect(rotatedRecoveryCode, isNot(equals(recoveryCode)));
      repo.lock();
      await expectLater(
        () => repo.recoverWithRecoveryKey(
          recoveryCode: recoveryCode,
          newMasterPassword: 'ShouldFail#2029',
          enforceMinKdfParams: false,
        ),
        throwsA(isA<SafeCodeCryptoException>()),
      );
      await repo.recoverWithRecoveryKey(
        recoveryCode: rotatedRecoveryCode,
        newMasterPassword: 'RotatedRecovery#2029',
        enforceMinKdfParams: false,
      );
      expect(repo.isUnlocked, isTrue);

      // 本地加密备份 (.safecode.bak) 与恢复 + Bitwarden/KeePass/CSV 导入
      final ie = GeneralImporterExporter(repo: repo, crypto: crypto);
      final bakBytes = await ie.createEncryptedBackup(
        backupPassword: 'BackupSecret#2026',
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );
      expect(String.fromCharCodes(bakBytes).contains('SshKeyPassphrase'), isFalse);

      final restoredCount = await ie.restoreEncryptedBackup(
        backupBytes: bakBytes,
        backupPassword: 'BackupSecret#2026',
        targetVaultId: repo.defaultVault!.id,
        enforceMinKdfParams: false,
      );
      expect(restoredCount, 1);

      // Bitwarden JSON 导入
      final bwItems = ie.parseGeneralImport(
        source: GeneralImportSource.bitwardenJson,
        targetVaultId: repo.defaultVault!.id,
        content: jsonEncode({
          'items': [
            {
              'name': 'GitHub Demo',
              'type': 1,
              'login': {
                'username': 'dev@example.invalid',
                'password': 'GhDemoPass#123456',
                'uris': [
                  {'uri': 'https://github.com'}
                ],
              },
            }
          ],
        }),
      );
      expect(bwItems.single.payload.title, 'GitHub Demo');
    } finally {
      repo.lock();
      await db.close();
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    }
  });

  test('SecurityCenter detects weak, reused, stale, and k-Anonymity breached passwords without sending full hash',
      () async {
    final now = DateTime.utc(2026, 11, 28);
    final oldDate = now.subtract(const Duration(days: 240));

    final items = [
      VaultItem(
        id: '1',
        vaultId: 'v1',
        type: VaultItemType.websiteLogin,
        payload: const VaultItemPayload(title: 'Weak1', password: '123456'),
        createdAt: oldDate,
        updatedAt: oldDate,
      ),
      VaultItem(
        id: '2',
        vaultId: 'v1',
        type: VaultItemType.websiteLogin,
        payload: const VaultItemPayload(title: 'Weak2', password: '123456'),
        createdAt: now,
        updatedAt: now,
      ),
    ];

    final sha1Hash = await crypto.Sha1().hash(utf8.encode('123456'));
    final sha1Full = sha1Hash.bytes
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join()
        .toUpperCase();
    final sentPrefixes = <String>[];

    final svc = SecurityCenterService(
      hibpFetcher: (prefix5) async {
        sentPrefixes.add(prefix5);
        expect(prefix5.length, 5); // 严禁发送超过 5 位前缀
        return '${sha1Full.substring(5)}:99999\r\n';
      },
    );

    final breaches = await svc.checkBreachesKAnonymity(items);
    expect(sentPrefixes.length, 1); // 同前缀缓存命中，只请求 1 次
    expect(breaches['1'], 99999);
    expect(breaches['2'], 99999);

    final report = svc.analyzeLocal(items, now: now, breachedCounts: breaches);
    expect(report.weakItems.length, 2);
    expect(report.reusedGroups.length, 1);
    expect(report.staleItems.length, 1);
    expect(report.securityScore, lessThan(40));
  });

  test('SyncClient enforces HTTPS on remote hosts and detects server revision rollback',
      () async {
    expect(
      () => SyncClient.validateServerUrl('http://evil.example.com'),
      throwsA(isA<FormatException>()),
    );

    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((req) async {
      req.response
        ..statusCode = 200
        ..headers.contentType = ContentType.json
        ..write(jsonEncode({'revision': 5, 'entities': []}));
      await req.response.close();
    });

    try {
      final client = SyncClient();
      final cfg = SyncConfig(
        serverUrl: 'http://127.0.0.1:${server.port}',
        highestSeenRevision: 10, // 本地高水位高于服务端返回的 5 -> 必须触发防回滚异常
      );
      await expectLater(
        client.pullIncremental(config: cfg, bearerToken: 'demo-token'),
        throwsA(isA<SyncRollbackDetectedException>()),
      );
    } finally {
      await server.close(force: true);
    }
  });

  test('CloudSyncMerger prevents old offline device from overwriting newer cloud item and preserves true concurrent conflicts',
      () {
    final t0 = DateTime.utc(2026, 11, 28, 8, 0, 0);
    final t1 = DateTime.utc(2026, 11, 28, 8, 10, 0);
    final t2 = DateTime.utc(2026, 11, 28, 8, 20, 0);

    // 场景 1：旧设备 (rev 1, t0) 同步云端较新版本 (rev 2, t1) -> 必须拉取新版，绝不覆盖云端
    final oldLocal = CloudSyncItemRecord(
      id: 'item-1',
      vaultId: 'v1',
      type: VaultItemType.websiteLogin,
      payload: const VaultItemPayload(title: 'GitHub', password: 'old-password'),
      revision: 1,
      createdAt: t0,
      updatedAt: t0,
    );
    final newerRemote = CloudSyncItemRecord(
      id: 'item-1',
      vaultId: 'v1',
      type: VaultItemType.websiteLogin,
      payload: const VaultItemPayload(title: 'GitHub', password: 'new-password'),
      revision: 2,
      createdAt: t0,
      updatedAt: t1,
    );

    final merge1 = CloudSyncMerger.merge(
      localItems: [oldLocal],
      remoteSnapshot: CloudSyncSnapshot(
        vaultRevision: 5,
        deviceId: 'device-a',
        updatedAt: t1,
        items: [newerRemote],
      ),
      localHighestRevision: 3,
      lastSyncAt: t0,
    );
    expect(merge1.pulledUpdated, 1);
    expect(merge1.conflictCopiesCreated, 0);
    expect(merge1.mergedItems.single.payload.password, 'new-password');

    // 场景 2：双端在 lastSyncAt (t0) 后均离线修改了同一条目 -> 保留较新者并自动留冲突副本 + 合并密码历史
    final localEdited = CloudSyncItemRecord(
      id: 'item-2',
      vaultId: 'v1',
      type: VaultItemType.websiteLogin,
      payload: const VaultItemPayload(title: 'Bank', password: 'local-new-pwd'),
      revision: 2,
      createdAt: t0,
      updatedAt: t2,
    );
    final remoteEdited = CloudSyncItemRecord(
      id: 'item-2',
      vaultId: 'v1',
      type: VaultItemType.websiteLogin,
      payload: const VaultItemPayload(title: 'Bank', password: 'remote-new-pwd'),
      revision: 2,
      createdAt: t0,
      updatedAt: t1,
    );

    final merge2 = CloudSyncMerger.merge(
      localItems: [localEdited],
      remoteSnapshot: CloudSyncSnapshot(
        vaultRevision: 6,
        deviceId: 'device-b',
        updatedAt: t1,
        items: [remoteEdited],
      ),
      localHighestRevision: 5,
      lastSyncAt: t0,
    );
    expect(merge2.conflictCopiesCreated, 1);
    expect(merge2.mergedItems.length, 2);
    final primary = merge2.mergedItems.firstWhere((e) => e.id == 'item-2');
    final copy = merge2.mergedItems.firstWhere((e) => e.id != 'item-2');
    expect(primary.payload.password, 'local-new-pwd');
    expect(
      primary.payload.passwordHistory.any((h) => h.password == 'remote-new-pwd'),
      isTrue,
    );
    expect(copy.payload.title, contains('同步冲突副本'));
    expect(copy.payload.password, 'remote-new-pwd');
  });

  test('CloudSyncEngine WebDAV end-to-end encrypted sync retries on HTTP 412 and leaks zero plaintext',
      () async {
    final tempDir = await Directory.systemTemp.createTemp('webdav_sync_');
    final db = VaultDatabase(
      customPath: p.join(tempDir.path, 'vault.db'),
      databaseFactoryOverride: databaseFactoryFfi,
    );
    final cryptoEng = DartCryptoEngine();
    final repo = VaultRepository(database: db, crypto: cryptoEng);
    final fastKdf = KdfParams(
      memoryKiB: 1024,
      iterations: 1,
      parallelism: 1,
      salt: cryptoEng.generateRandomBytes(32),
    );

    List<int>? storedCipherBytes;
    var etagCounter = 1;
    var simulateFirstPut412 = false;
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((req) async {
      if (req.method == 'PROPFIND' || req.method == 'MKCOL') {
        req.response.statusCode = 207;
        await req.response.close();
      } else if (req.method == 'GET') {
        if (storedCipherBytes == null) {
          req.response.statusCode = 404;
        } else {
          req.response
            ..statusCode = 200
            ..headers.set(HttpHeaders.etagHeader, '"v$etagCounter"')
            ..add(storedCipherBytes!);
        }
        await req.response.close();
      } else if (req.method == 'PUT') {
        final body = await req.fold<List<int>>([], (a, b) => a..addAll(b));
        if (simulateFirstPut412) {
          simulateFirstPut412 = false;
          req.response.statusCode = 412;
          await req.response.close();
          return;
        }
        storedCipherBytes = body;
        etagCounter++;
        req.response
          ..statusCode = 201
          ..headers.set(HttpHeaders.etagHeader, '"v$etagCounter"');
        await req.response.close();
      } else {
        req.response.statusCode = 405;
        await req.response.close();
      }
    });

    try {
      await repo.initializeNewVault(
        masterPassword: 'SyncMaster#2026',
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );
      await repo.createItem(
        type: VaultItemType.websiteLogin,
        payload: const VaultItemPayload(
          title: 'SecretBank',
          username: 'alice',
          password: 'UltraSecretBankPassword#99',
        ),
      );

      final engine = CloudSyncEngine(repo: repo, cryptoEngine: cryptoEng);
      final cfg = SyncConfig(
        provider: CloudSyncProvider.webdav,
        serverUrl: 'http://127.0.0.1:${server.port}',
        username: 'u',
        password: 'p',
        deviceId: 'dev-1',
      );

      await engine.testConnection(cfg);
      final r1 = await engine.syncNow(cfg);
      expect(r1.pushedCount, 1);
      expect(storedCipherBytes, isNotNull);
      expect(
        utf8.decode(storedCipherBytes!, allowMalformed: true),
        isNot(contains('UltraSecretBankPassword')),
      );

      // 模拟并发写入 412 重试
      await repo.createItem(
        type: VaultItemType.secureNote,
        payload: const VaultItemPayload(title: 'Note2', notes: 'hello'),
      );
      simulateFirstPut412 = true;
      final r2 = await engine.syncNow(
        cfg.copyWith(
          highestSeenRevision: r1.newVaultRevision,
          lastSyncAt: r1.syncedAt,
        ),
      );
      expect(r2.newVaultRevision, greaterThan(r1.newVaultRevision));
    } finally {
      await server.close(force: true);
      repo.lock();
      await db.close();
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    }
  });

  test('Archive, recently viewed history, auto-backup and local data erase work end-to-end',
      () async {
    final tempDir = await Directory.systemTemp.createTemp('vault_wipe_test_');
    final db = VaultDatabase(
      customPath: p.join(tempDir.path, 'vault.db'),
      databaseFactoryOverride: databaseFactoryFfi,
    );
    final cryptoEng = DartCryptoEngine();
    final repo = VaultRepository(database: db, crypto: cryptoEng);
    final fastKdf = KdfParams(
      memoryKiB: 1024,
      iterations: 1,
      parallelism: 1,
      salt: cryptoEng.generateRandomBytes(32),
    );

    try {
      await repo.initializeNewVault(
        masterPassword: 'PinTestMaster#2026',
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );

      final masterPassword = repo.sessionMasterPassword!;

      // 归档、最近查看历史、有效期解析
      final card = await repo.createItem(
        type: VaultItemType.bankCard,
        payload: const VaultItemPayload(
          title: 'Visa',
          password: 'CardSecret#123',
          customFields: [
            CustomField(
              id: 'exp',
              label: '有效期',
              value: '12/28',
              isProtected: false,
              fieldType: 'expiry',
            ),
          ],
        ),
      );
      expect(card.payload.parsedExpiryDate()?.year, 2028);
      expect(card.payload.parsedExpiryDate()?.month, 12);

      await repo.recordItemViewed(card.id);
      expect(await repo.getRecentlyViewedIds(), [card.id]);

      await repo.toggleArchive(card.id);
      expect(repo.getItemById(card.id)!.payload.isArchived, isTrue);

      // 单条密码自动填充开关：默认开启，切换为关闭后持久化，可再次开启
      expect(repo.getItemById(card.id)!.payload.allowAutofill, isTrue);
      await repo.toggleAutofill(card.id);
      expect(repo.getItemById(card.id)!.payload.allowAutofill, isFalse);

      // 验证缺少 allowAutofill 字段的旧 JSON 默认反序列化为 true
      final legacyPayload = VaultItemPayload.fromJson({'title': 'Legacy'});
      expect(legacyPayload.allowAutofill, isTrue);
      expect(
        VaultItemPayload.fromJson(
          const VaultItemPayload(title: 'Blocked', allowAutofill: false)
              .toJson(),
        ).allowAutofill,
        isFalse,
      );

      repo.lock();
      await repo.unlock(masterPassword, enforceMinKdfParams: false);
      expect(repo.getItemById(card.id)!.payload.allowAutofill, isFalse);

      await repo.toggleAutofill(card.id);
      expect(repo.getItemById(card.id)!.payload.allowAutofill, isTrue);

      // 自动加密备份（密文不泄露明文）
      final backupPath = await repo.createAutoEncryptedBackup(
        targetDirOverride: tempDir,
      );
      final backupContent = await File(backupPath).readAsString();
      expect(backupContent, contains('SAFECODE_AUTOBACKUP_V2'));
      expect(backupContent, isNot(contains('CardSecret#123')));

      // 抹除本机全部数据
      await repo.eraseAllLocalData();
      expect(await repo.isInitialized(), isFalse);
    } finally {
      repo.lock();
      await db.close();
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    }
  });

  test('CloudOAuthService generates valid S256 PKCE verifier/challenge and provider endpoints',
      () async {
    final pkce = await CloudOAuthService.generatePkce();
    expect(pkce.verifier.length, greaterThanOrEqualTo(40));
    expect(pkce.challenge.length, greaterThanOrEqualTo(40));
    expect(pkce.challenge, isNot(equals(pkce.verifier)));
    expect(pkce.state.length, greaterThanOrEqualTo(16));

    final g = CloudOAuthService.endpointsFor(CloudSyncProvider.googleDrive);
    final o = CloudOAuthService.endpointsFor(CloudSyncProvider.oneDrive);
    final d = CloudOAuthService.endpointsFor(CloudSyncProvider.dropbox);
    expect(g.authorizeEndpoint, startsWith('https://accounts.google.com/'));
    expect(o.authorizeEndpoint, startsWith('https://login.microsoftonline.com/'));
    expect(d.authorizeEndpoint, startsWith('https://www.dropbox.com/'));
  });

  test('Fresh install restores cloud vault across different devices using same master password (SAFECODE_SYNC_V2)',
      () async {
    final tempDir = await Directory.systemTemp.createTemp('cloud_restore_v2_');
    final dbA = VaultDatabase(
      customPath: p.join(tempDir.path, 'device_a.db'),
      databaseFactoryOverride: databaseFactoryFfi,
    );
    final dbB = VaultDatabase(
      customPath: p.join(tempDir.path, 'device_b.db'),
      databaseFactoryOverride: databaseFactoryFfi,
    );
    final cryptoEng = DartCryptoEngine();
    final repoA = VaultRepository(database: dbA, crypto: cryptoEng);
    final repoB = VaultRepository(database: dbB, crypto: cryptoEng);

    final fastKdf = KdfParams(
      memoryKiB: 1024,
      iterations: 1,
      parallelism: 1,
      salt: cryptoEng.generateRandomBytes(32),
    );

    Uint8List? cloudBytes;
    var cloudEtag = '"v1"';
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((req) async {
      if (req.method == 'GET') {
        if (cloudBytes == null) {
          req.response.statusCode = 404;
        } else {
          req.response.headers.set('etag', cloudEtag);
          req.response.add(cloudBytes!);
        }
        await req.response.close();
        return;
      }
      if (req.method == 'PUT') {
        final chunks = await req.toList();
        cloudBytes = Uint8List.fromList(chunks.expand((e) => e).toList());
        cloudEtag = '"v2"';
        req.response.statusCode = 201;
        await req.response.close();
        return;
      }
      req.response.statusCode = 200;
      await req.response.close();
    });

    try {
      const sharedMasterPwd = 'CrossDeviceMaster#2026';
      await repoA.initializeNewVault(
        masterPassword: sharedMasterPwd,
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );
      await repoA.createItem(
        type: VaultItemType.websiteLogin,
        payload: const VaultItemPayload(
          title: 'GitHub Prod',
          username: 'dev@safecode.app',
          password: 'SuperSecretGitHubPassword!42',
        ),
      );

      final engineA = CloudSyncEngine(
        repo: repoA,
        cryptoEngine: cryptoEng,
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );
      final cfg = SyncConfig(
        provider: CloudSyncProvider.webdav,
        serverUrl: 'http://127.0.0.1:${server.port}',
        allowInsecureLanHttp: true,
        deviceId: 'device-a',
      );
      final upReport = await engineA.syncNow(cfg);
      expect(upReport.pushedCount, 1);
      expect(cloudBytes, isNotNull);
      final envelopeJson =
          jsonDecode(utf8.decode(cloudBytes!)) as Map<String, dynamic>;
      expect(envelopeJson['magic'], 'SAFECODE_SYNC_V2');

      // 全新设备 B：拥有完全不同的本地 UserKey，仅凭相同主密码即可从云端完整恢复
      await repoB.initializeNewVault(
        masterPassword: sharedMasterPwd,
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );
      final engineB = CloudSyncEngine(
        repo: repoB,
        cryptoEngine: cryptoEng,
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );
      final restoreReport =
          await engineB.syncNow(cfg.copyWith(deviceId: 'device-b'));
      expect(restoreReport.pulledNew, 1);
      final restoredItems = repoB.listItems();
      expect(restoredItems.length, 1);
      expect(restoredItems.first.payload.title, 'GitHub Prod');
      expect(
        restoredItems.first.payload.password,
        'SuperSecretGitHubPassword!42',
      );

      // 验证设备 B 通过生物识别/UserKey 解锁（无主密码内存会话）仍能继续同步
      final userKeyB = repoB.exportCurrentUserKeyCopy();
      repoB.lock();
      await repoB.unlockWithUserKey(userKeyB);
      expect(repoB.sessionMasterPassword, isNull);
      final bioSyncReport = await engineB.syncNow(
        cfg.copyWith(
          deviceId: 'device-b',
          highestSeenRevision: restoreReport.newVaultRevision,
          lastSyncAt: restoreReport.syncedAt,
        ),
      );
      expect(bioSyncReport.newVaultRevision, restoreReport.newVaultRevision);

      final id = restoredItems.single.id;
      await repoA.permanentlyDeleteItem(id);
      final deleted = await engineA.syncNow(cfg.copyWith(
        highestSeenRevision: upReport.newVaultRevision,
        lastSyncAt: upReport.syncedAt,
      ));
      expect(deleted.newVaultRevision, greaterThan(upReport.newVaultRevision));
      expect(repoA.listAllItems(), isEmpty);
      expect(repoB.listAllItems(), hasLength(1));

      await engineB.syncNow(cfg.copyWith(
        deviceId: 'device-b',
        highestSeenRevision: bioSyncReport.newVaultRevision,
        lastSyncAt: bioSyncReport.syncedAt,
      ));
      expect(repoB.listAllItems(), isEmpty);
      repoB.lock();
      await repoB.unlockWithUserKey(userKeyB);
      expect(await repoB.listPurgedItemIds(), {id});

      const newPassword = 'new-master-password-fixture';
      final oldRemote = jsonDecode(utf8.decode(cloudBytes!)) as Map<String, dynamic>;
      final rotateConfig = cfg.copyWith(highestSeenRevision: deleted.newVaultRevision);
      await expectLater(
        repoA.changeMasterPassword(
          currentPassword: sharedMasterPwd,
          newPassword: newPassword,
          enforceMinKdfParams: false,
          rotateCloudPassword: () async {
            throw const CloudSyncPreconditionFailedException();
          },
        ),
        throwsA(isA<CloudSyncPreconditionFailedException>()),
      );
      expect(repoA.sessionMasterPassword, sharedMasterPwd);
      await repoA.changeMasterPassword(
        currentPassword: sharedMasterPwd,
        newPassword: newPassword,
        enforceMinKdfParams: false,
        rotateCloudPassword: () => engineA.rotateMasterPassword(
          rotateConfig, previousPassword: sharedMasterPwd, newPassword: newPassword,
        ),
      );
      final rotated = jsonDecode(utf8.decode(cloudBytes!)) as Map<String, dynamic>;
      expect(rotated['wrappedSyncKey'], isNot(oldRemote['wrappedSyncKey']));
      await expectLater(
        engineB.syncNow(cfg, masterPasswordOverride: sharedMasterPwd),
        throwsA(isA<CloudSyncDecryptException>().having(
          (e) => e.kind, 'kind', CloudSyncFailureKind.wrongMasterPassword,
        )),
      );
      await engineB.syncNow(cfg, masterPasswordOverride: newPassword);
      expect(await repoB.listPurgedItemIds(), {id});
      await engineA.rotateMasterPassword(
        rotateConfig, previousPassword: sharedMasterPwd, newPassword: newPassword,
      );
      expect(jsonDecode(utf8.decode(cloudBytes!)), rotated);

    } finally {
      await server.close(force: true);
      repoA.lock();
      repoB.lock();
      await dbA.close();
      await dbB.close();
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    }
  });

  test('Legacy SAFECODE_SYNC_V1 auto-upgrades to V2 on original device sync with zero item changes',
      () async {
    final tempDir = await Directory.systemTemp.createTemp('v1_upgrade_');
    final dbA = VaultDatabase(
      customPath: p.join(tempDir.path, 'vault_a.db'),
      databaseFactoryOverride: databaseFactoryFfi,
    );
    final dbB = VaultDatabase(
      customPath: p.join(tempDir.path, 'vault_b.db'),
      databaseFactoryOverride: databaseFactoryFfi,
    );
    final cryptoEng = DartCryptoEngine();
    final repoA = VaultRepository(database: dbA, crypto: cryptoEng);
    final repoB = VaultRepository(database: dbB, crypto: cryptoEng);
    final fastKdf = KdfParams(
      memoryKiB: 1024,
      iterations: 1,
      parallelism: 1,
      salt: cryptoEng.generateRandomBytes(32),
    );

    Uint8List? cloudBytes;
    var etagCounter = 1;
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((req) async {
      if (req.method == 'PROPFIND' || req.method == 'MKCOL') {
        req.response.statusCode = 207;
        await req.response.close();
        return;
      }
      if (req.method == 'GET') {
        if (cloudBytes == null) {
          req.response.statusCode = 404;
        } else {
          req.response.statusCode = 200;
          req.response.headers.set(HttpHeaders.etagHeader, '"v$etagCounter"');
          req.response.add(cloudBytes!);
        }
        await req.response.close();
        return;
      }
      if (req.method == 'PUT') {
        final chunks = await req.toList();
        cloudBytes = Uint8List.fromList(chunks.expand((e) => e).toList());
        etagCounter++;
        req.response.statusCode = 201;
        await req.response.close();
        return;
      }
      req.response.statusCode = 200;
      await req.response.close();
    });

    try {
      const sharedPwd = 'LegacyUpgradeMaster#2026';
      await repoA.initializeNewVault(
        masterPassword: sharedPwd,
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );
      await repoA.createItem(
        type: VaultItemType.websiteLogin,
        payload: const VaultItemPayload(
          title: 'Legacy Entry',
          username: 'legacy@safecode.app',
          password: 'LegacySecretPassword#1',
        ),
      );

      // 1. 验证：无主密码会话首次上传绝不偷偷写回单设备 V1，而是提示需要主密码
      final userKeyA = repoA.exportCurrentUserKeyCopy();
      repoA.lock();
      await repoA.unlockWithUserKey(userKeyA);

      final engineA = CloudSyncEngine(
        repo: repoA,
        cryptoEngine: cryptoEng,
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );
      final cfg = SyncConfig(
        provider: CloudSyncProvider.webdav,
        serverUrl: 'http://127.0.0.1:${server.port}',
        allowInsecureLanHttp: true,
        deviceId: 'device-a',
      );
      await expectLater(
        () => engineA.syncNow(cfg),
        throwsA(
          isA<CloudSyncDecryptException>().having(
            (e) => e.kind,
            'kind',
            CloudSyncFailureKind.needMasterPasswordForUpload,
          ),
        ),
      );

      // 2. 模拟云盘上残留无法解密的旧版 V1（例如原设备已重装）-> 触发 legacyV1Unreadable
      final fakeBox = await cryptoEng.encrypt(
        key: cryptoEng.generateRandomBytes(32),
        plaintext: Uint8List.fromList(utf8.encode('{}')),
        aad: Uint8List.fromList(utf8.encode('safecode:cloud-sync:v1')),
      );
      cloudBytes = Uint8List.fromList(
        utf8.encode(jsonEncode({'magic': 'SAFECODE_SYNC_V1', 'box': fakeBox.toJson()})),
      );

      repoA.lock();
      await repoA.unlock(sharedPwd, enforceMinKdfParams: false);
      expect(repoA.isUnlocked, isTrue);

      await expectLater(
        () => engineA.syncNow(cfg),
        throwsA(
          isA<CloudSyncDecryptException>().having(
            (e) => e.kind,
            'kind',
            CloudSyncFailureKind.legacyV1Unreadable,
          ),
        ),
      );

      // 3. 使用 forceOverwriteRemote 用当前设备覆盖云端为 V2 跨设备格式
      final overwriteReport =
          await engineA.syncNow(cfg, forceOverwriteRemote: true);
      expect(overwriteReport.upgradedFromLegacyV1, isTrue);
      expect(overwriteReport.pushedCount, 1);
      expect(
        (jsonDecode(utf8.decode(cloudBytes!)) as Map<String, dynamic>)['magic'],
        'SAFECODE_SYNC_V2',
      );

      // 4. 全新设备 B 仅凭同一主密码成功恢复
      await repoB.initializeNewVault(
        masterPassword: sharedPwd,
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );
      final engineB = CloudSyncEngine(
        repo: repoB,
        cryptoEngine: cryptoEng,
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );
      final restoreReport =
          await engineB.syncNow(cfg.copyWith(deviceId: 'device-b'));
      expect(restoreReport.pulledNew, 1);
      expect(repoB.listItems().single.payload.title, 'Legacy Entry');
    } finally {
      await server.close(force: true);
      repoA.lock();
      repoB.lock();
      await dbA.close();
      await dbB.close();
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    }
  });
}
