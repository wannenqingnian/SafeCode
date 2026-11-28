import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as cryptography;
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/crypto/crypto_models.dart';
import 'package:safecode/core/importers/general_importer_exporter.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:safecode/features/browser/in_app_browser_screen.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

void main() {
  setUpAll(sqfliteFfiInit);

  test('Browser fills only the exact saved HTTPS origin', () {
    const saved = ['accounts.example.test/login', 'http://legacy.example.test'];
    expect(
      credentialFillOrigin('https://accounts.example.test/profile', saved),
      'https://accounts.example.test',
    );
    for (final page in [
      'http://accounts.example.test',
      'https://accounts.example.test:444',
      'https://sub.accounts.example.test',
      'https://accounts.example.test.other.test',
      'https://legacy.example.test',
      'about:blank',
    ]) {
      expect(credentialFillOrigin(page, saved), isNull, reason: page);
    }
  });

  test('Editing preserves attachments and both backup formats restore them on a new vault', () async {
    final dir = await Directory.systemTemp.createTemp('safecode_restore_test');
    final crypto = DartCryptoEngine();
    VaultRepository createRepo(String name) => VaultRepository(
      database: VaultDatabase(
        customPath: p.join(dir.path, name),
        databaseFactoryOverride: databaseFactoryFfi,
      ),
      crypto: crypto,
    );
    final source = createRepo('source.db');
    final target = createRepo('target.db');
    addTearDown(() async {
      for (final repo in [source, target]) {
        repo.lock();
        await repo.database.close();
      }
      await dir.delete(recursive: true);
    });
    final fastKdf = KdfParams(
      memoryKiB: 1024,
      iterations: 1,
      parallelism: 1,
      salt: crypto.generateRandomBytes(32),
    );
    const sourcePassword = 'fixture source password';
    const backupPassword = 'fixture backup password';
    await source.initializeNewVault(
      masterPassword: sourcePassword,
      kdfParamsOverride: fastKdf,
      enforceMinKdfParams: false,
    );
    await target.initializeNewVault(
      masterPassword: 'fixture different password',
      kdfParamsOverride: fastKdf,
      enforceMinKdfParams: false,
    );
    final work = await source.createVault('Work');
    final root = await source.createFolder(vaultId: work.id, name: 'Root');
    final child = await source.createFolder(
      vaultId: work.id,
      name: 'Child',
      parentId: root.id,
    );
    final item = await source.createItem(
      type: VaultItemType.secureNote,
      payload: const VaultItemPayload(title: 'Record with attachment'),
      vaultId: work.id,
      folderId: child.id,
    );
    final bytes = Uint8List.fromList([0, 2, 255, 17]);
    final attachment = await source.addAttachment(
      itemId: item.id,
      fileName: 'data.bin',
      plaintextBytes: bytes,
    );
    expect(await source.readAttachmentBytes(attachment.id), bytes);
    await source.toggleFavorite(item.id);
    expect(await source.readAttachmentBytes(attachment.id), bytes);

    final manual = await GeneralImporterExporter(repo: source, crypto: crypto)
        .createEncryptedBackup(
          backupPassword: backupPassword,
          kdfParamsOverride: fastKdf,
          enforceMinKdfParams: false,
        );
    final sourceKey = source.exportCurrentUserKeyCopy();
    source.lock();
    await source.unlockWithUserKey(sourceKey);
    crypto.zeroize(sourceKey);
    expect(source.sessionMasterPassword, isNull);
    final path = await source.createAutoEncryptedBackup(targetDirOverride: dir);
    final automatic = await File(path).readAsBytes();
    final importer = GeneralImporterExporter(repo: target, crypto: crypto);
    Future<int> restore(Uint8List archive, String password) =>
        importer.restoreEncryptedBackup(
          backupBytes: archive,
          backupPassword: password,
          targetVaultId: target.defaultVault!.id,
          enforceMinKdfParams: false,
        );
    await expectLater(
      restore(automatic, backupPassword),
      throwsA(isA<SafeCodeCryptoException>()),
    );
    expect(target.vaults, hasLength(1));

    for (final (archive, password) in [
      (manual, backupPassword),
      (automatic, sourcePassword),
    ]) {
      final existing = target.vaults.map((v) => v.id).toSet();
      expect(await restore(archive, password), 1);
      final restoredWork = target.vaults.singleWhere(
        (v) => v.name == 'Work' && !existing.contains(v.id),
      );
      final folders = target.listFolders(vaultId: restoredWork.id);
      final restoredChild = folders.singleWhere((f) => f.name == 'Child');
      expect(
        restoredChild.parentId,
        folders.singleWhere((f) => f.name == 'Root').id,
      );
      final restored = target.listAllItems(vaultId: restoredWork.id).single;
      expect(restored.folderId, restoredChild.id);
      expect(restored.isFavorite, isTrue);
      final restoredAttachment = restored.payload.attachments.single;
      expect(restoredAttachment.fileName, 'data.bin');
      expect(await target.readAttachmentBytes(restoredAttachment.id), bytes);
    }

    final originalKey = source.exportCurrentUserKeyCopy();
    final legacyKey =
        await cryptography.Hkdf(
          hmac: cryptography.Hmac.sha256(),
          outputLength: 32,
        ).deriveKey(
          secretKey: cryptography.SecretKey(originalKey),
          nonce: utf8.encode('safecode:autobackup-salt:v1'),
          info: utf8.encode('safecode:autobackup-key:v1'),
        );
    crypto.zeroize(originalKey);
    final legacyBox = await crypto.encrypt(
      key: Uint8List.fromList(await legacyKey.extractBytes()),
      plaintext: Uint8List.fromList(
        utf8.encode(
          jsonEncode({
            'version': 1,
            'items': [
              {
                'type': 'secureNote',
                'payload': source.getItemById(item.id)!.payload.toJson(),
              },
            ],
          }),
        ),
      ),
      aad: Uint8List.fromList(utf8.encode('safecode:v2:auto_backup:v1')),
    );
    final legacy = Uint8List.fromList(
      utf8.encode(
        jsonEncode({
          'magic': 'SAFECODE_AUTOBACKUP_V1',
          'box': legacyBox.toJson(),
        }),
      ),
    );
    await expectLater(
      restore(legacy, ''),
      throwsA(isA<SafeCodeCryptoException>()),
    );
    final oldInPlace = GeneralImporterExporter(repo: source, crypto: crypto);
    expect(
      await oldInPlace.restoreEncryptedBackup(
        backupBytes: legacy,
        backupPassword: '',
        targetVaultId: source.defaultVault!.id,
      ),
      1,
    );
    expect(
      source
          .listItems(vaultId: source.defaultVault!.id)
          .single
          .payload
          .attachments,
      isEmpty,
    );
  });

  test(
    'Schema upgrade removes the legacy PIN wrapper and keeps vault data',
    () async {
      final dir = await Directory.systemTemp.createTemp(
        'safecode_pin_migrate_test',
      );
      final db = VaultDatabase(
        customPath: p.join(dir.path, 'vault.db'),
        databaseFactoryOverride: databaseFactoryFfi,
      );
      addTearDown(() async {
        await db.close();
        await dir.delete(recursive: true);
      });
      final old = await db.open();
      await old.execute('DROP TABLE purged_items');
      await old.setVersion(3);
      await old.insert('local_meta', {
        'key': 'pin_wrapped_user_key',
        'value': 'legacy pin wrapper',
      });
      await old.insert('local_meta', {
        'key': 'preferred_unlock_method',
        'value': 'pin',
      });
      await old.insert('local_meta', {
        'key': 'wrapped_user_key',
        'value': 'keep this key',
      });
      await db.close();

      final upgraded = await db.open();
      final rows = {
        for (final row in await upgraded.query('local_meta'))
          row['key']: row['value'],
      };
      expect(rows, {
        'preferred_unlock_method': 'password',
        'wrapped_user_key': 'keep this key',
      });
      expect(await upgraded.query('purged_items'), isEmpty);
    },
  );
}
