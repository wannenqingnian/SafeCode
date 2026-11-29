import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/crypto/crypto_models.dart';
import 'package:safecode/core/sync/cloud_sync_engine.dart';
import 'package:safecode/core/sync/sync_client.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

class _InMemoryCloudAdapter
    implements CloudStorageAdapter, CloudAttachmentStorageAdapter {
  RemoteEncryptedBlob? snapshot;
  final Map<String, Uint8List> attachmentBlobs = {};
  int uploadAttachmentCalls = 0;

  @override
  Future<void> testConnection() async {}

  @override
  Future<RemoteEncryptedBlob?> download() async => snapshot;

  @override
  Future<String?> upload(Uint8List bytes, {String? ifMatchEtag}) async {
    final nextEtag = '"etag-${DateTime.now().microsecondsSinceEpoch}"';
    snapshot = RemoteEncryptedBlob(bytes: Uint8List.fromList(bytes), etag: nextEtag);
    return nextEtag;
  }

  @override
  Future<Uint8List?> downloadAttachment(String sha256Hex) async =>
      attachmentBlobs[sha256Hex];

  @override
  Future<void> uploadAttachment(String sha256Hex, Uint8List bytes) async {
    uploadAttachmentCalls++;
    attachmentBlobs[sha256Hex] = Uint8List.fromList(bytes);
  }
}

void main() {
  setUpAll(() {
    sqfliteFfiInit();
    databaseFactory = databaseFactoryFfi;
  });

  final fastKdf = KdfParams(
    memoryKiB: 1024,
    iterations: 1,
    parallelism: 1,
    salt: Uint8List.fromList(List.generate(32, (i) => i + 1)),
  );

  Future<({VaultRepository repo, Directory dir})> createTestRepo(String label) async {
    final dir = await Directory.systemTemp.createTemp('sync_v2_$label');
    final db = VaultDatabase(
      customPath: p.join(dir.path, 'vault.db'),
      databaseFactoryOverride: databaseFactoryFfi,
    );
    return (
      repo: VaultRepository(
        database: db,
        crypto: DartCryptoEngine(),
      ),
      dir: dir,
    );
  }

  test(
    'Phase 1: Cross-device v2 sync restores multi-vaults, nested folders, encrypted attachments, dedup, and folder tombstones',
    () async {
      final cloud = _InMemoryCloudAdapter();
      const masterPassword = 'MasterSyncPassword!2026';

      // 设备 A 初始化并创建多保险库、嵌套文件夹与加密附件
      final setupA = await createTestRepo('device_a_');
      final setupB = await createTestRepo('device_b_');
      addTearDown(() async {
        await setupA.repo.database.close();
        await setupB.repo.database.close();
        if (await setupA.dir.exists()) await setupA.dir.delete(recursive: true);
        if (await setupB.dir.exists()) await setupB.dir.delete(recursive: true);
      });
      final repoA = setupA.repo;
      await repoA.initializeNewVault(
        masterPassword: masterPassword,
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );
      final workVault = await repoA.createVault('工作保险库');
      final parentFolder = await repoA.createFolder(
        vaultId: workVault.id,
        name: '研发部',
      );
      final childFolder = await repoA.createFolder(
        vaultId: workVault.id,
        name: '生产密钥',
        parentId: parentFolder.id,
      );
      final itemA = await repoA.createItem(
        vaultId: workVault.id,
        folderId: childFolder.id,
        type: VaultItemType.websiteLogin,
        payload: const VaultItemPayload(
          title: 'Prod Console',
          username: 'ops@safecode.dev',
          password: 'UltraSecretProdPassword!',
          urls: ['https://console.safecode.dev'],
        ),
      );
      final rawBytes = Uint8List.fromList(
        utf8.encode('-----BEGIN PRIVATE KEY-----\nSAFE_CODE_ATTACHMENT_BODY\n-----END PRIVATE KEY-----'),
      );
      final attA = await repoA.addAttachment(
        itemId: itemA.id,
        fileName: 'prod.pem',
        plaintextBytes: rawBytes,
        mimeType: 'application/x-pem-file',
      );
      // 同一内容附加到另一条目，验证按内容 SHA-256 去重只上传一次
      final itemA2 = await repoA.createItem(
        vaultId: workVault.id,
        folderId: parentFolder.id,
        type: VaultItemType.secureNote,
        payload: const VaultItemPayload(title: 'Backup Key Copy'),
      );
      await repoA.addAttachment(
        itemId: itemA2.id,
        fileName: 'prod_copy.pem',
        plaintextBytes: rawBytes,
        mimeType: 'application/x-pem-file',
      );

      final engineA = CloudSyncEngine(
        repo: repoA,
        cryptoEngine: DartCryptoEngine(),
        adapterFactory: (_) => cloud,
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );
      const syncCfgA = SyncConfig(
        provider: CloudSyncProvider.webdav,
        serverUrl: 'https://dav.example.com/dav/',
        deviceId: 'device-a',
        autoSyncEnabled: true,
      );

      final reportA = await engineA.syncNow(syncCfgA);
      expect(reportA.pushedCount, 2);
      expect(reportA.attachmentsUploaded, 1); // 内容相同去重，仅上传 1 次
      expect(cloud.uploadAttachmentCalls, 1);
      expect(cloud.attachmentBlobs.length, 1);
      // 确认云端附件是密文，不包含明文片段
      final remoteCiphertext = utf8.decode(cloud.attachmentBlobs.values.first);
      expect(remoteCiphertext.contains('SAFE_CODE_ATTACHMENT_BODY'), isFalse);

      // 设备 B 全新空库，使用相同主密码执行同步
      final repoB = setupB.repo;
      await repoB.initializeNewVault(
        masterPassword: masterPassword,
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );
      final engineB = CloudSyncEngine(
        repo: repoB,
        cryptoEngine: DartCryptoEngine(),
        adapterFactory: (_) => cloud,
        kdfParamsOverride: fastKdf,
        enforceMinKdfParams: false,
      );
      const syncCfgB = SyncConfig(
        provider: CloudSyncProvider.webdav,
        serverUrl: 'https://dav.example.com/dav/',
        deviceId: 'device-b',
        autoSyncEnabled: true,
      );

      final reportB = await engineB.syncNow(syncCfgB);
      expect(reportB.pulledNew, 2);
      expect(reportB.attachmentsDownloaded, 2);

      // 验证设备 B 完整重建了原保险库与嵌套文件夹（未落入默认库）
      expect(repoB.vaults.any((v) => v.id == workVault.id && v.name == '工作保险库'), isTrue);
      final foldersB = repoB.listFolders(vaultId: workVault.id);
      expect(foldersB.any((f) => f.id == parentFolder.id && f.name == '研发部'), isTrue);
      expect(
        foldersB.any(
          (f) =>
              f.id == childFolder.id &&
              f.name == '生产密钥' &&
              f.parentId == parentFolder.id,
        ),
        isTrue,
      );

      final syncedItemB =
          repoB.listAllItems().firstWhere((i) => i.id == itemA.id);
      expect(syncedItemB.vaultId, workVault.id);
      expect(syncedItemB.folderId, childFolder.id);
      expect(syncedItemB.payload.attachments.length, 1);

      // 验证设备 B 可直接解密读取附件本体且字节完全一致
      final decryptedOnB = await repoB.readAttachmentBytes(attA.id);
      expect(decryptedOnB, rawBytes);

      // 验证文件夹删除墓碑同步：设备 A 删除子文件夹后，设备 B 同步时同步删除且不会回弹
      await repoA.deleteFolder(childFolder.id);
      await engineA.syncNow(
        syncCfgA.copyWith(
          highestSeenRevision: reportA.newVaultRevision,
          lastSyncAt: reportA.syncedAt,
        ),
      );
      await engineB.syncNow(
        syncCfgB.copyWith(
          highestSeenRevision: reportB.newVaultRevision,
          lastSyncAt: reportB.syncedAt,
        ),
      );
      expect(
        repoB.listFolders(vaultId: workVault.id).any((f) => f.id == childFolder.id),
        isFalse,
      );
    },
  );
}
