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

class _InMemoryCloudAdapter implements CloudStorageAdapter {
  RemoteEncryptedBlob? snapshot;

  @override
  Future<void> testConnection() async {}

  @override
  Future<RemoteEncryptedBlob?> download() async => snapshot;

  @override
  Future<String?> upload(Uint8List bytes, {String? ifMatchEtag}) async {
    final nextEtag = '"etag-${DateTime.now().microsecondsSinceEpoch}"';
    snapshot = RemoteEncryptedBlob(
      bytes: Uint8List.fromList(bytes),
      etag: nextEtag,
    );
    return nextEtag;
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
    salt: Uint8List.fromList(List.generate(32, (i) => i + 7)),
  );

  test(
    'Syncable Passkey migrates across devices via E2EE cloud sync with zero plaintext exposure',
    () async {
      final dirA = await Directory.systemTemp.createTemp('sc_pk_a_');
      final dirB = await Directory.systemTemp.createTemp('sc_pk_b_');
      final cloud = _InMemoryCloudAdapter();
      const masterPassword = 'PasskeySyncMaster#2026';

      try {
        final dbA = VaultDatabase(
          customPath: p.join(dirA.path, 'vault.db'),
          databaseFactoryOverride: databaseFactoryFfi,
        );
        final dbB = VaultDatabase(
          customPath: p.join(dirB.path, 'vault.db'),
          databaseFactoryOverride: databaseFactoryFfi,
        );
        final repoA = VaultRepository(database: dbA, crypto: DartCryptoEngine());
        final repoB = VaultRepository(database: dbB, crypto: DartCryptoEngine());

        // 设备 A 初始化保险库并写入带可同步 Passkey 的网站条目
        await repoA.initializeNewVault(
          masterPassword: masterPassword,
        );
        const testPkcs8 =
            'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg_test_private_key_material_0123456789';
        final createdAt = DateTime.utc(2026, 11, 30, 1, 0, 0);
        final passkey = PasskeyCredential(
          credentialId: 'cred_id_sync_0123456789abcdef0123456789abc',
          rpId: 'github.com',
          userHandle: 'dXNlcl9oYW5kbGVfMTIzNA',
          username: 'alice@example.com',
          privateKeyPkcs8: testPkcs8,
          createdAt: createdAt,
        );

        await repoA.createItem(
          type: VaultItemType.websiteLogin,
          payload: VaultItemPayload(
            title: 'GitHub',
            username: 'alice@example.com',
            urls: const ['https://github.com'],
            passkeys: [passkey],
          ),
        );

        final engineA = CloudSyncEngine(
          repo: repoA,
          cryptoEngine: DartCryptoEngine(),
          adapterFactory: (_) => cloud,
          kdfParamsOverride: fastKdf,
          enforceMinKdfParams: false,
        );
        const cfgA = SyncConfig(
          provider: CloudSyncProvider.webdav,
          serverUrl: 'https://dav.example.com/dav/',
          deviceId: 'device-a',
          autoSyncEnabled: true,
        );
        final reportA = await engineA.syncNow(cfgA);
        expect(reportA.pushedCount, 1);

        // 零知识校验：云端密文绝不能泄露私钥或域名明文
        final remoteBytes = cloud.snapshot?.bytes ?? Uint8List(0);
        expect(remoteBytes.isNotEmpty, isTrue);
        final remoteAscii = utf8.decode(remoteBytes, allowMalformed: true);
        expect(remoteAscii.contains(testPkcs8), isFalse);
        expect(remoteAscii.contains('github.com'), isFalse);

        // 换新设备 B：用同一主密码初始化并从云端同步恢复
        await repoB.initializeNewVault(
          masterPassword: masterPassword,
        );
        final engineB = CloudSyncEngine(
          repo: repoB,
          cryptoEngine: DartCryptoEngine(),
          adapterFactory: (_) => cloud,
          kdfParamsOverride: fastKdf,
          enforceMinKdfParams: false,
        );
        const cfgB = SyncConfig(
          provider: CloudSyncProvider.webdav,
          serverUrl: 'https://dav.example.com/dav/',
          deviceId: 'device-b',
          autoSyncEnabled: true,
        );
        await engineB.syncNow(cfgB);

        final restoredItems =
            repoB.listAllItems().where((i) => !i.isDeleted).toList();
        expect(restoredItems.length, 1);
        final restoredPasskeys = restoredItems.first.payload.passkeys;
        expect(restoredPasskeys.length, 1);
        expect(restoredPasskeys.first.credentialId, passkey.credentialId);
        expect(restoredPasskeys.first.rpId, 'github.com');
        expect(restoredPasskeys.first.userHandle, passkey.userHandle);
        expect(restoredPasskeys.first.username, 'alice@example.com');
        expect(restoredPasskeys.first.privateKeyPkcs8, testPkcs8);

        await dbA.close();
        await dbB.close();
      } finally {
        await dirA.delete(recursive: true);
        await dirB.delete(recursive: true);
      }
    },
  );
}
