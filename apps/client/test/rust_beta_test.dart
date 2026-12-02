import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:cryptography/cryptography.dart' as reference;
import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/crypto/crypto_models.dart';
import 'package:safecode/core/crypto/password_generator.dart';
import 'package:safecode/core/crypto/rust_argon2_ffi.dart';
import 'package:safecode/core/crypto/totp_engine.dart';
import 'package:safecode/core/importers/general_importer_exporter.dart';
import 'package:safecode/core/importers/safeincloud/sic_db_codec.dart';
import 'package:safecode/core/importers/safeincloud/sic_importer_service.dart';
import 'package:safecode/core/importers/safeincloud/sic_models.dart';
import 'package:safecode/core/importers/safeincloud/sic_xml_csv_parser.dart';
import 'package:safecode/core/importers/onepassword/onepux_importer.dart';
import 'package:safecode/core/security/security_center_service.dart';
import 'package:safecode/core/sync/cloud_sync_engine.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

void main() {
  final library = Platform.environment['SAFECODE_RUST_TEST_LIBRARY'];
  group('Native Rust beta compatibility', skip: library == null, () {
    late DartCryptoEngine dart;
    late DartCryptoEngine rust;
    late RustVaultCrypto bridge;

    setUpAll(() {
      sqfliteFfiInit();
      bridge = RustVaultCrypto(DynamicLibrary.open(library!));
      dart = DartCryptoEngine();
      rust = DartCryptoEngine(rustVault: bridge);
    });

    test('Rust password strength agrees with Dart for UTF-16 input', () {
      expect(RustArgon2Ffi.isAvailable, isTrue);
      final native = PasswordGenerator();
      final fallback = PasswordGenerator(secureRandom: Random(1));
      final rng = Random(42);
      final units = [65, 97, 50, 33, 0, 10, 0x2028, 0x5bc6, 0xd800, 0xdc00];
      final samples = [
        '',
        '!!!',
        '😃😃😃',
        '密密密',
        '\n\n\n',
        '§£¥',
        '§£¥·€',
        'Ab1!Ab1!Ab1!',
        for (var i = 0; i < 250; i++)
          String.fromCharCodes(
            List.generate(i % 97, (_) => units[rng.nextInt(units.length)]),
          ),
      ];
      for (final password in samples) {
        final expected = fallback.evaluateStrength(password);
        final actual = native.evaluateStrength(password);
        final viaFfi = bridge.evaluatePasswordStrength(password);
        expect(actual.score, expected.score);
        expect(viaFfi.score, expected.score);
        expect(actual.entropyBits, expected.entropyBits);
        expect(viaFfi.entropyBits, expected.entropyBits);
        expect(actual.level, expected.level);
        expect(actual.feedback, expected.feedback);
      }
    }, skip: !const bool.fromEnvironment('SAFECODE_RUST_BETA'));

    test('Rust identity keys and signatures interoperate with Dart', () async {
      final keys = await rust.generateIdentityKeyPair();
      addTearDown(keys.zeroize);
      final message = Uint8List.fromList(
        utf8.encode('Synthetic signing fixture'),
      );
      final oldX = await reference.X25519().newKeyPairFromSeed(
        keys.x25519PrivateKey,
      );
      expect(keys.x25519PublicKey, (await oldX.extractPublicKey()).bytes);
      final oldEd = await reference.Ed25519().newKeyPairFromSeed(
        keys.ed25519Seed,
      );
      expect(keys.ed25519PublicKey, (await oldEd.extractPublicKey()).bytes);

      final fromRust = await rust.ed25519Sign(
        seed: keys.ed25519Seed,
        message: message,
      );
      final fromDart = await dart.ed25519Sign(
        seed: keys.ed25519Seed,
        message: message,
      );
      expect(fromRust, fromDart);
      expect(
        await dart.ed25519Verify(
          publicKey: keys.ed25519PublicKey,
          message: message,
          signature: fromRust,
        ),
        isTrue,
      );
      expect(
        await rust.ed25519Verify(
          publicKey: keys.ed25519PublicKey,
          message: message,
          signature: fromDart,
        ),
        isTrue,
      );
      expect(
        await rust.ed25519Verify(
          publicKey: keys.ed25519PublicKey,
          message: Uint8List(0),
          signature: fromDart,
        ),
        isFalse,
      );
      expect(await rust.sha256(message), await dart.sha256(message));
      expect(await rust.sha256(Uint8List(0)), await dart.sha256(Uint8List(0)));
    });

    test(
      'Rust 2SKD master derivation matches the legacy Dart pipeline',
      () async {
        final params = KdfParams(
          memoryKiB: 1024,
          iterations: 1,
          parallelism: 1,
          salt: Uint8List.fromList(
            List<int>.generate(32, (index) => index + 1),
          ),
        );
        for (final secret in <Uint8List?>[
          null,
          Uint8List.fromList(List<int>.generate(16, (index) => index + 20)),
        ]) {
          final expected = await dart.deriveMasterKeyMaterial(
            masterPassword: 'Synthetic 2SKD master password',
            params: params,
            secretKey: secret,
            accountId: secret == null ? '' : 'synthetic-account',
            enforceMinParams: false,
          );
          final actual = await rust.deriveMasterKeyMaterial(
            masterPassword: 'Synthetic 2SKD master password',
            params: params,
            secretKey: secret,
            accountId: secret == null ? '' : 'synthetic-account',
            enforceMinParams: false,
          );
          expect(actual.authKey, expected.authKey);
          expect(actual.masterEncryptionKey, expected.masterEncryptionKey);
          expected.zeroize();
          actual.zeroize();
        }
      },
    );

    test('Rust recovery keys match the Dart format and parser', () {
      final raw = Uint8List.fromList(List<int>.generate(32, (index) => index));
      final rustFormatted = rust.formatRecoveryKey(raw);
      expect(rustFormatted, dart.formatRecoveryKey(raw));
      expect(rustFormatted, hasLength(64));
      expect(rust.parseRecoveryKey(rustFormatted), raw);
      expect(
        rust.parseRecoveryKey(rustFormatted.toLowerCase().replaceAll('-', ' ')),
        raw,
      );
      expect(
        () => rust.parseRecoveryKey('!' * 52),
        throwsA(isA<SafeCodeCryptoException>()),
      );
      expect(
        bridge.recoveryKey(input: raw.sublist(0, 31), format: true).status,
        2,
      );
    });

    test('Rust assembles WebAuthn registration and assertion data', () {
      String challenge(int byte) => base64Url
          .encode(Uint8List(32)..fillRange(0, 32, byte))
          .replaceAll('=', '');
      final userHandle = base64Url
          .encode(Uint8List(16)..fillRange(0, 16, 8))
          .replaceAll('=', '');
      final created = bridge.createWebAuthnCredential(
        rpId: 'login.example',
        origin: 'https://login.example',
        challenge: challenge(7),
        userHandle: userHandle,
        username: 'alice@example.com',
      );
      final authData = base64Url.decode(
        base64Url.normalize(created['response']['authenticatorData'] as String),
      );
      expect(authData[32], 0x5d);
      expect(created['response']['publicKeyAlgorithm'], -7);

      final signed = bridge.createWebAuthnAssertion(
        rpId: 'login.example',
        origin: 'https://login.example',
        challenge: challenge(9),
        credentialId: created['credentialId'] as String,
        userHandle: created['userHandle'] as String,
        privateKeyPkcs8: created['privateKeyPkcs8'] as String,
      );
      final assertionData = base64Url.decode(
        base64Url.normalize(signed['authenticatorData'] as String),
      );
      expect(assertionData[32], 0x1d);
      expect(signed['signature'], isNotEmpty);
    });

    test('Rust detects native SafeInCloud databases and export formats', () {
      final native = bridge.detectSafeInCloud(
        Uint8List.fromList([5, 5, 1, 0]),
        'SafeInCloud.db',
      );
      expect(native['format'], 'nativeDb');
      expect(native['schemaVersion'], 1);
      expect(native['isVerifiedVersion'], isTrue);
      final csv = bridge.detectSafeInCloud(
        Uint8List.fromList(utf8.encode('title,username\nFixture,alice')),
        'export.csv',
      );
      expect(csv['format'], 'csv');
      expect(csv['isVerifiedVersion'], isTrue);
    });

    test('Rust validates and assembles backup snapshot references', () {
      final snapshot = bridge.buildBackupSnapshot({
        'vaults': [
          {'id': 'vault-a', 'name': 'Primary'},
        ],
        'folders': [
          {
            'id': 'folder-a',
            'vaultId': 'vault-a',
            'parentId': null,
            'name': 'Root',
          },
        ],
        'items': [
          {
            'vaultId': 'vault-a',
            'folderId': 'folder-a',
            'type': 0,
            'isFavorite': false,
            'createdAt': '2026-01-01T00:00:00.000Z',
            'updatedAt': '2026-01-01T00:00:00.000Z',
            'deletedAt': null,
            'payload': {'title': 'Synthetic', 'attachments': []},
            'attachments': [
              {
                'fileName': 'fixture.bin',
                'mimeType': 'application/octet-stream',
                'bytes': 'AAEC',
              },
            ],
          },
        ],
      });
      expect(snapshot['version'], 3);
      expect(snapshot['items'][0]['folderId'], 'folder-a');
      expect(
        () => bridge.buildBackupSnapshot({
          'vaults': [
            {'id': 'vault-a', 'name': 'Primary'},
          ],
          'folders': <Object>[],
          'items': [
            {
              'vaultId': 'missing',
              'folderId': null,
              'type': 0,
              'isFavorite': false,
              'createdAt': '2026-01-01T00:00:00.000Z',
              'updatedAt': '2026-01-01T00:00:00.000Z',
              'deletedAt': null,
              'payload': {'title': 'Broken', 'attachments': <Object>[]},
              'attachments': <Object>[],
            },
          ],
        }),
        throwsFormatException,
      );
    });

    test('Rust security audit matches the security center report shape', () {
      final now = DateTime.utc(2026, 7, 1);
      final old = now.subtract(const Duration(days: 200));
      VaultItem item(String id, String password, DateTime updated) => VaultItem(
        id: id,
        vaultId: 'vault',
        type: VaultItemType.websiteLogin,
        payload: VaultItemPayload(title: id, password: password),
        createdAt: updated,
        updatedAt: updated,
      );
      final items = [
        item('weak', '123456', old),
        item('reused-a', 'V7!k#Q2p@L9z', now),
        item('reused-b', 'V7!k#Q2p@L9z', now),
      ];
      final report = SecurityCenterService().analyzeLocal(
        items,
        now: now,
        breachedCounts: const {'weak': 100},
      );
      expect(report.totalChecked, 3);
      expect(report.weakItems.map((item) => item.id), ['weak']);
      expect(report.staleItems.map((item) => item.id), ['weak']);
      expect(report.reusedGroups.single.map((item) => item.id), [
        'reused-a',
        'reused-b',
      ]);
      expect(report.securityScore, lessThan(100));
    });

    test(
      'Rust sync plans preserve Dart conflict, deletion and rollback behavior',
      () {
        final base = DateTime.utc(2026, 1, 1);
        CloudSyncItemRecord record(
          String id,
          int rev,
          int offset,
          String value, {
          List<PasswordHistoryEntry> history = const [],
          bool deleted = false,
          bool favorite = false,
        }) => CloudSyncItemRecord(
          id: id,
          vaultId: 'fixture',
          type: VaultItemType.websiteLogin,
          payload: VaultItemPayload(
            title: id,
            password: value,
            passwordHistory: history,
          ),
          revision: rev,
          createdAt: base,
          updatedAt: base.add(Duration(microseconds: offset)),
          isFavorite: favorite,
          deletedAt: deleted ? base : null,
        );
        final olderHistory = [
          for (var i = 0; i < 34; i++)
            PasswordHistoryEntry(
              password: 'old-$i',
              changedAt: base.subtract(Duration(seconds: i + 1)),
            ),
        ];
        final recent = PasswordHistoryEntry(
          password: 'shared history',
          changedAt: base.add(const Duration(microseconds: 8)),
        );
        final local = [
          record('outbound', 1, 0, 'out'),
          record('updated', 1, 0, 'old'),
          record('equivalent', 1, 5, 'same'),
          record('local-wins', 4, 0, 'local'),
          record(
            'conflict',
            2,
            1,
            'local conflict',
            favorite: true,
            deleted: true,
            history: [
              PasswordHistoryEntry(
                password: recent.password,
                changedAt: base.add(const Duration(microseconds: 9)),
              ),
              PasswordHistoryEntry(
                password: '',
                changedAt: base.add(const Duration(seconds: 1)),
              ),
              ...olderHistory,
            ],
          ),
          record('purged', 1, 0, 'remove'),
        ];
        final remote = CloudSyncSnapshot(
          vaultRevision: 7,
          deviceId: 'fixture',
          updatedAt: base,
          items: [
            record('inbound', 1, 0, 'in'),
            record('updated', 2, 1, 'new'),
            record('equivalent', 2, 4, 'same'),
            record('local-wins', 3, 1, 'remote'),
            record('conflict', 2, 2, 'remote conflict', history: [recent]),
            record('purged', 2, 1, 'remote must not resurrect'),
          ],
          purgedItemIds: {'purged'},
        );
        CloudSyncMergeResult merge(bool useRust) => CloudSyncMerger.merge(
          localItems: local,
          remoteSnapshot: remote,
          localHighestRevision: 9,
          lastSyncAt: base,
          useRust: useRust,
        );
        Map<String, dynamic> stableRecord(CloudSyncItemRecord record) {
          final result = record.toJson();
          if (record.payload.title.endsWith(' (同步冲突副本)')) {
            result.remove('id');
            result.remove('createdAt');
            result.remove('updatedAt');
          }
          return result;
        }

        final expected = merge(false);
        final native = merge(true);
        expect(
          native.mergedItems.map(stableRecord),
          expected.mergedItems.map(stableRecord),
        );
        expect(
          native.itemsToSaveLocally.map(stableRecord),
          expected.itemsToSaveLocally.map(stableRecord),
        );
        expect(native.purgedItemIds, {'purged'});
        expect(native.pulledNew, 1);
        expect(native.pulledUpdated, 1);
        expect(native.pushedCount, 3);
        expect(native.conflictCopiesCreated, 1);
        final winner = native.mergedItems.singleWhere(
          (item) => item.id == 'conflict',
        );
        expect(winner.payload.passwordHistory.length, 30);
        expect(
          winner.payload.passwordHistory.first.changedAt,
          recent.changedAt,
        );
        expect(winner.payload.passwordHistory[1].password, 'local conflict');
        final copy = native.mergedItems.singleWhere(
          (item) => item.payload.title.endsWith(' (同步冲突副本)'),
        );
        expect(copy.payload.password, 'local conflict');
        expect(copy.isFavorite, isFalse);
        expect(copy.deletedAt, isNull);
        expect(native.rollbackGuarded, isTrue);
        expect(native.needsRemoteUpload, isTrue);
        expect(native.nextVaultRevision, 10);
      },
    );

    test('Rust sync structure preserves default vault and folder mapping', () {
      final old = DateTime.utc(2026, 1, 1);
      final newer = old.add(const Duration(microseconds: 1));
      CloudSyncVaultRecord vault(
        String id,
        String name,
        bool primary,
        DateTime date,
      ) => CloudSyncVaultRecord(
        id: id,
        name: name,
        isDefault: primary,
        createdAt: date,
        updatedAt: date,
      );
      CloudSyncFolderRecord folder(
        String id,
        String vaultId, {
        String? parentId,
      }) => CloudSyncFolderRecord(
        id: id,
        vaultId: vaultId,
        name: id,
        parentId: parentId,
        createdAt: old,
      );
      final remote = CloudSyncSnapshot(
        vaultRevision: 9,
        deviceId: 'fixture',
        updatedAt: newer,
        vaults: [
          vault('remote-default', 'Remote rename', true, newer),
          vault('purged-vault', 'Purged', false, newer),
        ],
        folders: [
          folder(
            'conflict-folder',
            'remote-default',
            parentId: 'remote-parent',
          ),
          folder('remote-folder', 'remote-default', parentId: 'remote-parent'),
          folder('removed-vault-folder', 'purged-vault'),
        ],
        deletedFolderIds: {'removed-folder'},
        items: [
          CloudSyncItemRecord(
            id: 'inbound',
            vaultId: 'remote-default',
            type: VaultItemType.websiteLogin,
            payload: const VaultItemPayload(title: 'Fixture'),
            revision: 1,
            createdAt: old,
            updatedAt: newer,
            folderId: 'removed-folder',
          ),
        ],
      );
      CloudSyncMergeResult run(bool useRust) => CloudSyncMerger.merge(
        localItems: [],
        remoteSnapshot: remote,
        localHighestRevision: 9,
        lastSyncAt: old,
        localVaults: [vault('local-default', 'Local', true, old)],
        localFolders: [
          folder('conflict-folder', 'local-default'),
          folder('removed-folder', 'local-default'),
        ],
        localDeletedVaultIds: {'purged-vault'},
        useRust: useRust,
      );
      final dart = run(false);
      final rust = run(true);
      expect(
        rust.mergedVaults.map((row) => row.toJson()),
        dart.mergedVaults.map((row) => row.toJson()),
      );
      expect(
        rust.mergedFolders.map((row) => row.toJson()),
        dart.mergedFolders.map((row) => row.toJson()),
      );
      expect(rust.mergedVaults.single.name, 'Remote rename');
      expect(rust.mergedVaults.single.createdAt, old);
      expect(rust.mergedFolders.map((row) => row.vaultId), [
        'local-default',
        'local-default',
      ]);
      expect(rust.mergedFolders.map((row) => row.parentId), [
        null,
        'remote-parent',
      ]);
      expect(rust.mergedItems.single.vaultId, 'local-default');
      expect(rust.mergedItems.single.folderId, isNull);
      expect(rust.deletedVaultIds, {'purged-vault'});
      expect(rust.deletedFolderIds, {'removed-folder'});
      expect(rust.needsRemoteUpload, isTrue);
      expect(rust.nextVaultRevision, 10);
    });

    test('Rust folder ordering matches the Dart topological fallback', () {
      List<String> dartOrder(
        List<({String id, String? parentId})> folders,
        Set<String> existing,
      ) {
        final remaining = List.of(folders);
        final inserted = <String>{};
        for (
          var pass = 0;
          pass < folders.length + 1 && remaining.isNotEmpty;
          pass++
        ) {
          var progressed = false;
          final deferred = <({String id, String? parentId})>[];
          for (final folder in remaining) {
            final parentReady =
                folder.parentId == null ||
                inserted.contains(folder.parentId) ||
                existing.contains(folder.parentId);
            if (parentReady) {
              inserted.add(folder.id);
              progressed = true;
            } else {
              deferred.add(folder);
            }
          }
          remaining
            ..clear()
            ..addAll(deferred);
          if (!progressed) break;
        }
        return [
          ...folders.where((f) => inserted.contains(f.id)).map((f) => f.id),
        ];
      }

      const folders = [
        (id: 'child', parentId: 'parent'),
        (id: 'parent', parentId: null),
        (id: 'root', parentId: null),
        (id: 'attached', parentId: 'local'),
        (id: 'orphan', parentId: 'missing'),
      ];
      const existing = {'local'};

      final plan = bridge.planCloudSyncFolderOrder(
        folders: folders,
        existingFolderIds: existing.toList(),
      );
      final rustOrdered = (plan['orderedIds'] as List).cast<String>();
      final rustOrphans = (plan['orphanIds'] as List).cast<String>();
      final dartOrdered = dartOrder(folders, existing);

      expect(
        rustOrdered,
        containsAll(dartOrdered),
        reason: 'Rust must place every folder the Dart fallback can place',
      );
      expect(
        rustOrdered.where((id) => rustOrphans.contains(id)),
        isEmpty,
        reason: 'orphan folders are attached to the vault root, not ordered',
      );
      expect(rustOrphans, ['orphan']);
      expect(rustOrdered, containsAll(['parent', 'root', 'attached']));
      expect(
        rustOrdered.indexOf('parent'),
        lessThan(rustOrdered.indexOf('child')),
        reason: 'a parent must be written before its child',
      );
    });

    test('Rust creates the same v4 schema as the Dart database', () async {
      final dir = await Directory.systemTemp.createTemp(
        'safecode-rust-schema-',
      );
      addTearDown(() => dir.delete(recursive: true));
      final stable = VaultDatabase(
        customPath: '${dir.path}/dart.db',
        databaseFactoryOverride: databaseFactoryFfi,
      );
      final native = VaultDatabase(
        customPath: '${dir.path}/new/rust.db',
        databaseFactoryOverride: databaseFactoryFfi,
        useRustItems: true,
      );
      addTearDown(stable.close);
      addTearDown(native.close);
      final expected = await stable.open();
      final created = await native.open();
      expect(
        (await created.rawQuery('PRAGMA user_version')).single.values.single,
        VaultDatabase.schemaVersion,
      );
      const schema = '''
        SELECT name, sql FROM sqlite_master
        WHERE name NOT GLOB 'sqlite_*' ORDER BY name
      ''';
      final expectedRows = await expected.rawQuery(schema);
      final createdRows = await created.rawQuery(schema);
      List<String> normalized(List<Map<String, Object?>> rows) => [
        for (final row in rows)
          '${row['name']}: ${(row['sql'] as String).replaceAll(RegExp(r'\s+'), ' ').trim()}',
      ];
      expect(normalized(createdRows), normalized(expectedRows));
      expect(await native.readItemRows(created), isEmpty);
    });

    test(
      'Dart and Rust read each other’s boxes and authenticate the original AAD',
      () async {
        final key = Uint8List.fromList(List.generate(32, (i) => i));
        final aad = Uint8List.fromList(
          utf8.encode('safecode:v2:item_payload:fixture:a'),
        );
        for (final algorithm in AeadAlgorithm.values) {
          for (final plaintext in [
            Uint8List(0),
            Uint8List.fromList(utf8.encode('保险库 fixture')),
          ]) {
            for (final (writer, reader) in [(dart, rust), (rust, dart)]) {
              final box = await writer.encrypt(
                plaintext: plaintext,
                key: key,
                aad: aad,
                algorithm: algorithm,
              );
              final decoded = EncryptedBox.fromEncodedString(
                box.toEncodedString(),
              );
              expect(
                await reader.decrypt(box: decoded, key: key, aad: aad),
                plaintext,
              );
              await expectLater(
                reader.decrypt(
                  box: decoded,
                  key: key,
                  aad: Uint8List.fromList([1]),
                ),
                throwsA(
                  isA<SafeCodeCryptoException>().having(
                    (e) => e.code,
                    'code',
                    CryptoErrorCode.authenticationFailed,
                  ),
                ),
              );
            }
          }
        }
      },
    );

    test('Rust TOTP matches the Dart engine and the RFC 6238 vectors', () async {
      const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
      final config = TotpConfig(
        secretBase32: secret,
        digits: 8,
        period: 30,
        algorithm: TotpAlgorithm.sha1,
      );
      final at = DateTime.fromMillisecondsSinceEpoch(59 * 1000, isUtc: true);
      final rustCode = await TotpEngine.generateCode(config, now: at);
      expect(rustCode, '94287082');

      final decoded = bridge.totpDecodeBase32(secret);
      expect(decoded, hasLength(20));
      expect(
        bridge.totpCode(algorithmId: 1, secret: decoded, counter: 1, digits: 8),
        rustCode,
      );

      for (final algorithm in TotpAlgorithm.values) {
        final algorithmId = switch (algorithm) {
          TotpAlgorithm.sha1 => 1,
          TotpAlgorithm.sha256 => 2,
          TotpAlgorithm.sha512 => 3,
        };
        final code = await TotpEngine.generateCode(
          TotpConfig(
            secretBase32: secret,
            digits: 8,
            period: 30,
            algorithm: algorithm,
          ),
          now: at,
        );
        expect(
          bridge.totpCode(
            algorithmId: algorithmId,
            secret: decoded,
            counter: 1,
            digits: 8,
          ),
          code,
          reason: 'Rust and Dart must agree for $algorithm',
        );
      }

      final parsed = bridge.totpParseUri(
        'otpauth://totp/Example%3Aalice%40example.com'
        '?secret=$secret&issuer=Other+Corp&digits=7&period=45&algorithm=sha256',
      );
      expect(parsed?['issuer'], 'Other Corp');
      expect(parsed?['accountName'], 'alice@example.com');
      expect(parsed?['digits'], 7);
      expect(parsed?['period'], 45);
      expect(parsed?['algorithm'], 'SHA256');
      expect(bridge.totpParseUri('otpauth://hotp/test?secret=$secret'), isNull);
    });

    test(
      'Rust hashes match the Dart reference and yield random bytes',
      () async {
        const sample = 'Password fixture for hashing';
        final bytes = Uint8List.fromList(utf8.encode(sample));

        final dartSha1 = await reference.Sha1().hash(bytes);
        final rustSha1 = bridge.hash(1, bytes);
        expect(rustSha1, dartSha1.bytes);

        final dartSha256 = await reference.Sha256().hash(bytes);
        expect(bridge.hash(2, bytes), dartSha256.bytes);

        final abcSha1 = bridge.hash(1, Uint8List.fromList(utf8.encode('abc')));
        expect(
          abcSha1
              .map((b) => b.toRadixString(16).padLeft(2, '0'))
              .join()
              .toUpperCase(),
          'A9993E364706816ABA3E25717850C26C9CD0D89D',
        );

        final random = bridge.randomBytes(32);
        expect(random, hasLength(32));
        expect(random, isNot(equals(bridge.randomBytes(32))));
      },
    );

    test('Rust general import/export round-trips every interchange format', () {
      final request = Uint8List.fromList(
        utf8.encode(
          jsonEncode({
            'exportedAt': '2026-12-02T10:00:00.000Z',
            'items': [
              {
                'id': 'item-1',
                'type': 'websiteLogin',
                'isFavorite': true,
                'updatedAt': '1764669600000',
                'payload': {
                  'title': 'GitHub Account',
                  'username': 'octocat',
                  'password': 'S3cur3!Password',
                  'urls': ['https://github.com'],
                  'email': 'octocat@github.com',
                  'notes': 'Primary developer login',
                  'totpUri':
                      'otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP',
                  'tags': ['Dev', 'Work'],
                  'customFields': [
                    {
                      'id': 'field-1',
                      'label': 'Recovery',
                      'value': '123',
                      'isProtected': true,
                    },
                  ],
                  'extraFields': {'Server': 'github.com'},
                  'fieldLayout': [
                    {'key': 'login', 'label': '账号'},
                  ],
                },
              },
            ],
          }),
        ),
      );
      addTearDown(() => request.fillRange(0, request.length, 0));
      for (var source = 0; source <= 8; source++) {
        final exported = bridge.generalImport(
          source: source,
          input: request,
          export: true,
        );
        expect(exported.status, 0, reason: 'export source $source');
        expect(exported.bytes, isNotEmpty);
        final parsed = bridge.generalImport(
          source: source,
          input: exported.bytes!,
          export: false,
        );
        expect(parsed.status, 0, reason: 'parse source $source');
        final items = jsonDecode(utf8.decode(parsed.bytes!)) as List<dynamic>;
        final payload =
            (items.single as Map<String, dynamic>)['payload']
                as Map<String, dynamic>;
        expect(payload['title'], 'GitHub Account');
        expect(payload['username'], 'octocat');
        expect(payload['password'], 'S3cur3!Password');
        expect(payload['urls'], contains('https://github.com'));
        expect(payload['notes'], 'Primary developer login');
      }
    });

    test('Rust sealed items are readable by Dart and vice versa', () async {
      final vaultKey = Uint8List.fromList(List.generate(32, (i) => i + 1));
      const vaultId = 'vault-fixture';
      const itemId = 'item-fixture';
      final payload = Uint8List.fromList(
        utf8.encode(jsonEncode({'title': '互操作条目', 'password': 'secret'})),
      );

      final sealed = bridge.sealItem(
        vaultId: vaultId,
        itemId: itemId,
        vaultKey: vaultKey,
        payloadJson: payload,
        algorithmId: 1,
      );
      expect(sealed.aadVersion, 2);

      final wrappedBox = EncryptedBox.fromEncodedString(
        sealed.encryptedItemKey,
      );
      final itemKey = await dart.decrypt(
        box: wrappedBox,
        key: vaultKey,
        aad: Uint8List.fromList(
          utf8.encode('safecode:v2:item_key:$vaultId:$itemId'),
        ),
      );
      final payloadBox = EncryptedBox.fromEncodedString(
        sealed.encryptedPayload,
      );
      expect(
        await dart.decrypt(
          box: payloadBox,
          key: itemKey,
          aad: Uint8List.fromList(
            utf8.encode('safecode:v2:item_payload:$vaultId:$itemId'),
          ),
        ),
        payload,
      );

      await expectLater(
        dart.decrypt(
          box: payloadBox,
          key: itemKey,
          aad: Uint8List.fromList(
            utf8.encode('safecode:v2:item_payload:$vaultId:other'),
          ),
        ),
        throwsA(isA<SafeCodeCryptoException>()),
      );
    });

    test(
      'Rust KeePass AES transform and cipher streams interoperate with Dart',
      () async {
        final key = Uint8List.fromList(List.generate(32, (i) => i + 1));
        final data = Uint8List.fromList(List.generate(95, (i) => i));
        final secretKey = reference.SecretKey(key);
        final aes = reference.AesCbc.with256bits(
          macAlgorithm: reference.MacAlgorithm.empty,
        );
        final iv = Uint8List(16);
        final blocks = <int>[];
        for (final start in [0, 16]) {
          var block = data.sublist(start, start + 16);
          for (var i = 0; i < 5; i++) {
            final box = await aes.encrypt(
              block,
              secretKey: secretKey,
              nonce: iv,
            );
            block = Uint8List.fromList(box.cipherText.sublist(0, 16));
          }
          blocks.addAll(block);
        }
        expect(
          bridge.kdbxAesKdf(data.sublist(0, 32), key, 5),
          (await reference.Sha256().hash(blocks)).bytes,
        );
        final cbc = await aes.encrypt(data, secretKey: secretKey, nonce: iv);
        expect(
          bridge.kdbxDecryptAes(Uint8List.fromList(cbc.cipherText), key, iv),
          data,
        );
        expect(
          () => bridge.kdbxDecryptAes(Uint8List(15), key, iv),
          throwsA(isA<SafeCodeCryptoException>()),
        );
        final nonce = Uint8List(12);
        final stream = await reference.Chacha20(
          macAlgorithm: reference.MacAlgorithm.empty,
        ).encrypt(data, secretKey: secretKey, nonce: nonce);
        final ciphertext = Uint8List.fromList(stream.cipherText);
        expect(bridge.kdbxChacha(ciphertext, key, nonce), data);
        expect(
          bridge.kdbxChacha(ciphertext.sublist(61), key, nonce, offset: 61),
          data.sublist(61),
        );
      },
    );

    test(
      'Rust derives the legacy cloud sync key using the original domains',
      () async {
        final userKey = Uint8List.fromList(List.generate(32, (i) => i));
        final original =
            await reference.Hkdf(
              hmac: reference.Hmac.sha256(),
              outputLength: 32,
            ).deriveKey(
              secretKey: reference.SecretKey(userKey),
              nonce: utf8.encode('safecode:cloud-sync-salt:v1'),
              info: utf8.encode('safecode:cloud-sync-key:v1'),
            );
        expect(
          await rust.deriveLegacyCloudSyncKey(userKey),
          await original.extractBytes(),
        );
      },
    );

    test(
      'Rust encrypted backups interoperate with the legacy Dart format',
      () async {
        const password = 'Synthetic encrypted backup password';
        final snapshot = Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'version': 3,
              'vaults': <Object>[],
              'folders': <Object>[],
              'items': <Object>[],
            }),
          ),
        );
        final kdf = KdfParams(
          memoryKiB: 1024,
          iterations: 1,
          parallelism: 1,
          salt: dart.generateRandomBytes(32),
        );
        final nativeEnvelope = bridge.sealEncryptedBackup(
          snapshot: snapshot,
          password: password,
          memoryKiB: kdf.memoryKiB,
          iterations: kdf.iterations,
          parallelism: kdf.parallelism,
          salt: kdf.salt,
          enforceMinimum: false,
        );
        final decoded =
            jsonDecode(utf8.decode(nativeEnvelope)) as Map<String, dynamic>;
        expect(decoded['magic'], 'SAFECODE_BAK');
        expect(decoded['version'], 3);
        final material = await dart.deriveMasterKeyMaterial(
          masterPassword: password,
          params: KdfParams.fromJson(decoded['kdf'] as Map<String, dynamic>),
          enforceMinParams: false,
        );
        try {
          final plaintext = await dart.decrypt(
            box: EncryptedBox.fromJson(decoded['box'] as Map<String, dynamic>),
            key: material.masterEncryptionKey,
            aad: Uint8List.fromList(
              utf8.encode('safecode:v2:encrypted_backup'),
            ),
          );
          expect(plaintext, snapshot);
        } finally {
          material.zeroize();
        }
        expect(
          bridge.openEncryptedBackup(
            envelope: nativeEnvelope,
            password: password,
            enforceMinimum: false,
          ),
          snapshot,
        );
        expect(
          () => bridge.openEncryptedBackup(
            envelope: nativeEnvelope,
            password: 'Incorrect synthetic backup password',
            enforceMinimum: false,
          ),
          throwsA(
            isA<SafeCodeCryptoException>().having(
              (error) => error.code,
              'code',
              CryptoErrorCode.authenticationFailed,
            ),
          ),
        );

        final legacyMaterial = await dart.deriveMasterKeyMaterial(
          masterPassword: password,
          params: kdf,
          enforceMinParams: false,
        );
        late EncryptedBox legacyBox;
        try {
          legacyBox = await dart.encrypt(
            plaintext: snapshot,
            key: legacyMaterial.masterEncryptionKey,
            aad: Uint8List.fromList(
              utf8.encode('safecode:v2:encrypted_backup'),
            ),
          );
        } finally {
          legacyMaterial.zeroize();
        }
        final legacyEnvelope = Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'magic': 'SAFECODE_BAK',
              'version': 3,
              'kdf': kdf.toJson(),
              'box': legacyBox.toJson(),
            }),
          ),
        );
        expect(
          bridge.openEncryptedBackup(
            envelope: legacyEnvelope,
            password: password,
            enforceMinimum: false,
          ),
          snapshot,
        );
      },
    );

    test(
      'Rust client creates and atomically restores encrypted backups',
      () async {
        final dir = await Directory.systemTemp.createTemp(
          'safecode-rust-encrypted-backup-',
        );
        addTearDown(() => dir.delete(recursive: true));
        final db = VaultDatabase(
          customPath: '${dir.path}/vault.db',
          databaseFactoryOverride: databaseFactoryFfi,
          useRustItems: true,
        );
        addTearDown(db.close);
        final repo = VaultRepository(database: db, crypto: rust);
        addTearDown(repo.lock);
        const masterPassword = 'Synthetic native vault password';
        const backupPassword = 'Synthetic native backup password';
        final kdf = KdfParams(
          memoryKiB: 1024,
          iterations: 1,
          parallelism: 1,
          salt: rust.generateRandomBytes(32),
        );
        await repo.initializeNewVault(
          masterPassword: masterPassword,
          kdfParamsOverride: kdf,
          enforceMinKdfParams: false,
        );
        await repo.createItem(
          type: VaultItemType.websiteLogin,
          payload: const VaultItemPayload(
            title: 'Native encrypted backup item',
            password: 'Synthetic native backup secret',
          ),
        );
        final importer = GeneralImporterExporter(repo: repo, crypto: rust);
        final envelope = await importer.createEncryptedBackup(
          backupPassword: backupPassword,
          kdfParamsOverride: kdf,
          enforceMinKdfParams: false,
        );
        expect(
          utf8.decode(envelope),
          isNot(contains('Synthetic native backup secret')),
        );
        expect(
          await importer.restoreEncryptedBackup(
            backupBytes: envelope,
            backupPassword: backupPassword,
            targetVaultId: repo.defaultVault!.id,
            enforceMinKdfParams: false,
          ),
          1,
        );
        expect(repo.vaults, hasLength(2));
        expect(
          repo.listAllItems().map((item) => item.payload.title),
          contains('Native encrypted backup item'),
        );
      },
    );

    test(
      'Rust opens existing automatic backups and Dart opens Rust backups',
      () async {
        final dir = await Directory.systemTemp.createTemp(
          'safecode-rust-backup-',
        );
        addTearDown(() => dir.delete(recursive: true));
        final path = '${dir.path}/vault.db';
        final legacyDb = VaultDatabase(
          customPath: path,
          databaseFactoryOverride: databaseFactoryFfi,
        );
        final nativeDb = VaultDatabase(
          customPath: path,
          databaseFactoryOverride: databaseFactoryFfi,
          useRustItems: true,
        );
        addTearDown(legacyDb.close);
        addTearDown(nativeDb.close);
        final legacyRepo = VaultRepository(database: legacyDb, crypto: dart);
        final nativeRepo = VaultRepository(database: nativeDb, crypto: rust);
        addTearDown(legacyRepo.lock);
        addTearDown(nativeRepo.lock);
        const password = 'Synthetic automatic backup';
        final kdf = KdfParams(
          memoryKiB: 1024,
          iterations: 1,
          parallelism: 1,
          salt: dart.generateRandomBytes(32),
        );
        await legacyRepo.initializeNewVault(
          masterPassword: password,
          kdfParamsOverride: kdf,
          enforceMinKdfParams: false,
        );
        await legacyRepo.createItem(
          type: VaultItemType.websiteLogin,
          payload: const VaultItemPayload(title: 'Synthetic auto backup item'),
        );
        final snapshot = await legacyRepo.exportBackupSnapshot();
        final dartFile = await legacyRepo.createAutoEncryptedBackup(
          targetDirOverride: dir,
        );
        final dartEnvelope = jsonDecode(
          await File(dartFile).readAsString(),
        ) as Map<String, dynamic>;
        Uint8List textBytes(String value) => utf8.encode(value);
        final meta = await legacyDb.readMetadata(await legacyDb.open());
        final material = await dart.deriveMasterKeyMaterial(
          masterPassword: password,
          params: kdf,
          enforceMinParams: false,
        );
        addTearDown(material.zeroize);
        final userKey = await dart.unwrapKey(
          wrappedKey: EncryptedBox.fromEncodedString(meta['wrapped_user_key']!),
          wrappingKey: material.masterEncryptionKey,
          aad: textBytes('safecode:v2:user_key'),
        );
        addTearDown(() => dart.zeroize(userKey));
        final oldKey = Uint8List.fromList(
          await (await reference.Hkdf(
                hmac: reference.Hmac.sha256(),
                outputLength: 32,
              ).deriveKey(
                secretKey: reference.SecretKey(userKey),
                nonce: textBytes('safecode:autobackup-salt:v1'),
                info: textBytes('safecode:autobackup-key:v1'),
              ))
              .extractBytes(),
        );
        addTearDown(() => dart.zeroize(oldKey));
        final oldBox = await dart.encrypt(
          plaintext: textBytes(jsonEncode(snapshot)),
          key: oldKey,
          aad: textBytes('safecode:v2:auto_backup:v1'),
        );
        legacyRepo.lock();
        await legacyDb.close();
        await nativeRepo.unlock(password, enforceMinKdfParams: false);
        expect(
          await nativeRepo.decryptAutoBackup({
            'magic': 'SAFECODE_AUTOBACKUP_V1',
            'box': oldBox.toJson(),
          }, password),
          snapshot,
        );
        final imported = await nativeRepo.decryptAutoBackup(
          dartEnvelope,
          password,
          enforceMinKdfParams: false,
        );
        expect(imported['vaults'], snapshot['vaults']);
        expect(imported['items'], snapshot['items']);
        final nativeSnapshot = await nativeRepo.exportBackupSnapshot();
        final nativeFile = await nativeRepo.createAutoEncryptedBackup(
          targetDirOverride: dir,
        );
        final nativeEnvelope = jsonDecode(
          await File(nativeFile).readAsString(),
        ) as Map<String, dynamic>;
        nativeRepo.lock();
        await nativeDb.close();
        await legacyRepo.unlock(password, enforceMinKdfParams: false);
        final reopened = await legacyRepo.decryptAutoBackup(
          nativeEnvelope,
          password,
          enforceMinKdfParams: false,
        );
        expect(reopened['vaults'], snapshot['vaults']);
        expect(reopened['items'], nativeSnapshot['items']);
      },
    );

    test(
      'Rust key metadata rolls back failed rotation and rejects stale writes',
      () async {
        final dir = await Directory.systemTemp.createTemp(
          'safecode-rust-rotation-',
        );
        addTearDown(() => dir.delete(recursive: true));
        final db = VaultDatabase(
          customPath: '${dir.path}/vault.db',
          databaseFactoryOverride: databaseFactoryFfi,
          useRustItems: true,
        );
        addTearDown(db.close);
        final repo = VaultRepository(database: db, crypto: rust);
        addTearDown(repo.lock);
        const old = 'Fixture old passphrase';
        const next = 'Fixture new passphrase';
        final recovery = await repo.initializeNewVault(
          masterPassword: old,
          kdfParamsOverride: KdfParams(
            memoryKiB: 1024,
            iterations: 1,
            parallelism: 1,
            salt: rust.generateRandomBytes(32),
          ),
          enforceMinKdfParams: false,
        );
        final work = await repo.createVault('Native second vault');
        final folder = await repo.createFolder(
          vaultId: work.id,
          name: 'Native folder',
        );
        final reminders = await Future.wait(
          List.generate(6, (_) => repo.updatePasswordReminder(dueAfterDays: 7)),
        );
        expect(reminders.where((shown) => shown), hasLength(1));
        await repo.recordRecentTemplate('fixture-template');
        expect(await repo.getRecentTemplateIds(), ['fixture-template']);
        await repo.resetRecentTemplates();
        expect(await repo.getRecentTemplateIds(), isEmpty);
        final item = await repo.createItem(
          vaultId: work.id,
          folderId: folder.id,
          type: VaultItemType.websiteLogin,
          payload: const VaultItemPayload(title: 'Rotation fixture'),
        );
        final conn = await db.open();
        final before = await db.readMetadata(conn);
        await conn.execute("""
        CREATE TRIGGER reject_rotation BEFORE INSERT ON local_meta
        WHEN NEW.key = 'wrapped_user_key'
        BEGIN SELECT RAISE(ABORT, 'fixture rollback'); END;
      """);
        Future<void> rotate() => repo.changeMasterPassword(
          currentPassword: old,
          newPassword: next,
          enforceMinKdfParams: false,
        );
        await expectLater(rotate(), throwsStateError);
        expect(await db.readMetadata(conn), before);
        repo.lock();
        await repo.unlock(old, enforceMinKdfParams: false);
        await conn.execute('DROP TRIGGER reject_rotation');
        await rotate();
        await expectLater(
          db.commitKeyMetadata(
            conn,
            expected: {'wrapped_user_key': before['wrapped_user_key']},
            updates: {'wrapped_user_key': before['wrapped_user_key']!},
          ),
          throwsStateError,
        );
        repo.lock();
        await repo.unlock(next, enforceMinKdfParams: false);
        expect(
          repo.vaults.any(
            (vault) => vault.id == work.id && vault.name == work.name,
          ),
          isTrue,
        );
        expect(repo.listFolders(vaultId: work.id).single.id, folder.id);
        expect(repo.getItemById(item.id)?.payload.title, 'Rotation fixture');
        repo.lock();
        await repo.recoverWithRecoveryKey(
          recoveryCode: recovery,
          newMasterPassword: 'Fixture recovered password',
          enforceMinKdfParams: false,
          rotateCloudPasswordAfterRecovery: true,
        );
        expect(await repo.cloudPasswordRotationPending(), isTrue);
        expect(repo.getItemById(item.id)?.payload.title, 'Rotation fixture');
      },
    );

    test(
      'Rust SQLite updates and purges an existing Dart vault atomically',
      () async {
        final directory = await Directory.systemTemp.createTemp(
          'safecode-rust-sqlite-',
        );
        addTearDown(() => directory.delete(recursive: true));
        final path = '${directory.path}/vault.db';
        final database = VaultDatabase(
          customPath: path,
          databaseFactoryOverride: databaseFactoryFfi,
        );
        final rustDatabase = VaultDatabase(
          customPath: path,
          databaseFactoryOverride: databaseFactoryFfi,
          useRustItems: true,
        );
        addTearDown(database.close);
        addTearDown(rustDatabase.close);
        const password = 'synthetic-beta-fixture-password';
        final secret = Uint8List.fromList(List.generate(16, (i) => i + 1));
        final params = KdfParams(
          memoryKiB: 1024,
          iterations: 1,
          parallelism: 1,
          salt: Uint8List.fromList(List.generate(32, (i) => 254 - i)),
        );
        final first = VaultRepository(database: database, crypto: dart);
        final second = VaultRepository(database: rustDatabase, crypto: rust);
        addTearDown(first.lock);
        addTearDown(second.lock);
        await first.initializeNewVault(
          masterPassword: password,
          secretKey: secret,
          accountId: 'fixture',
          kdfParamsOverride: params,
          enforceMinKdfParams: false,
        );
        final created = await first.createItem(
          type: VaultItemType.websiteLogin,
          payload: const VaultItemPayload(
            title: 'Old synthetic item',
            password: 'v1',
          ),
        );
        first.lock();
        await database.close();

        await second.unlock(
          password,
          secretKey: secret,
          accountId: 'fixture',
          enforceMinKdfParams: false,
        );
        final old = second.getItemById(created.id)!;
        expect(old.payload.password, 'v1');
        expect(await second.isInitialized(), isTrue);
        await second.setPreferredUnlockMethod('biometric');
        expect(await second.getPreferredUnlockMethod(), 'biometric');
        expect(
          await Future.wait(
            List.generate(4, (_) => second.incrementFailedUnlockCount()),
          ),
          unorderedEquals([1, 2, 3, 4]),
        );
        expect(await second.getFailedUnlockCount(), 4);
        await second.resetFailedUnlockCount();
        expect(await second.getFailedUnlockCount(), 0);
        final db = await rustDatabase.open();
        final outboxBefore = await db.query('sync_outbox');
        await db.execute('''
          CREATE TRIGGER reject_outbox_item BEFORE INSERT ON sync_outbox
          BEGIN SELECT RAISE(ABORT, 'fixture rollback'); END;
        ''');
        final edited = old.copyWith(
          payload: old.payload.copyWith(password: 'v2'),
        );
        await expectLater(second.upsertItem(edited), throwsStateError);
        expect(second.getItemById(created.id)!.payload.password, 'v1');
        final rows = await db.query('items');
        expect(rows.single['revision'], old.revision);
        expect(await db.query('sync_outbox'), outboxBefore);
        await db.execute('DROP TRIGGER reject_outbox_item');

        await second.upsertItem(edited);
        final outboxAfter = await db.query('sync_outbox', orderBy: 'seq');
        expect(outboxAfter.length, outboxBefore.length + 1);
        expect(outboxAfter.last['entity_id'], created.id);
        expect(outboxAfter.last['base_revision'], old.revision + 1);
        final rustCreated = await second.createItem(
          type: VaultItemType.websiteLogin,
          payload: const VaultItemPayload(title: 'Rust-created fixture'),
        );
        final payload = Uint8List.fromList([0, 1, 253, 255]);
        final attachment = await second.addAttachment(
          itemId: created.id,
          fileName: 'binary.dat',
          plaintextBytes: payload,
        );

        await first.unlock(
          password,
          secretKey: secret,
          accountId: 'fixture',
          enforceMinKdfParams: false,
        );
        final reopened = first.getItemById(created.id)!;
        expect(reopened.payload.password, 'v2');
        expect(reopened.payload.attachments.single.id, attachment.id);
        expect(await first.readAttachmentBytes(attachment.id), payload);
        await database.close();
        await second.saveSyncedAttachment(
          vaultId: created.vaultId,
          itemId: created.id,
          meta: attachment,
          plaintextBytes: payload,
        );
        expect(await first.readAttachmentBytes(attachment.id), payload);
        await database.close();
        await second.deleteAttachment(created.id, attachment.id);
        expect(await first.hasAttachmentBlob(attachment.id), isFalse);
        await database.close();
        expect(
          first.getItemById(rustCreated.id)?.payload.title,
          'Rust-created fixture',
        );
        expect(
          reopened.payload.passwordHistory.map((entry) => entry.password),
          unorderedEquals(['v1', 'v2']),
        );

        await db.insert('attachments', {
          'id': 'cascade-fixture',
          'item_id': created.id,
          'vault_id': created.vaultId,
          'encrypted_key': 'fixture',
          'encrypted_meta': 'fixture',
          'encrypted_blob': Uint8List.fromList([1]),
          'ciphertext_sha256': 'fixture',
          'byte_size': 1,
          'created_at': 1,
        });
        await second.permanentlyDeleteItem(created.id);
        expect(second.getItemById(created.id), isNull);
        expect((await db.query('items')).single['id'], rustCreated.id);
        expect(await db.query('attachments'), isEmpty);
        expect(await db.query('purged_items'), [
          {'id': created.id},
        ]);
        expect(await second.listPurgedItemIds(), {created.id});
        expect(
          await db.query(
            'sync_outbox',
            where: 'entity_id = ?',
            whereArgs: [created.id],
          ),
          isEmpty,
        );
        await expectLater(second.upsertItem(old), throwsStateError);

        final batch = [
          for (final id in ['import-a', 'import-b'])
            (
              item: VaultItem(
                id: id,
                vaultId: rustCreated.vaultId,
                type: rustCreated.type,
                payload: rustCreated.payload,
                createdAt: rustCreated.createdAt,
                updatedAt: rustCreated.updatedAt,
              ),
              rawAttachments: [
                (
                  fileName: 'import.dat',
                  mimeType: 'application/octet-stream',
                  bytes: payload,
                ),
              ],
            ),
        ];
        final beforeBatch = await db.query('sync_outbox');
        var progress = 0;
        Future<List<Map<String, Object?>>>? queuedRead;
        await expectLater(
          second.importBatchAtomically(
            vaultId: created.vaultId,
            entries: batch,
            isCancelled: () => progress == 1,
            onProgress: (done, _) {
              progress = done;
              queuedRead = db.query('attachments');
            },
          ),
          throwsA(isA<ImportCancelledException>()),
        );
        expect(await queuedRead!, isEmpty);
        expect(await db.query('attachments'), isEmpty);
        expect((await db.query('items')).single['id'], rustCreated.id);
        expect(await db.query('sync_outbox'), beforeBatch);
        expect(second.getItemById('import-a'), isNull);

        await db.execute("""
          CREATE TRIGGER reject_second_attachment BEFORE INSERT ON attachments
          WHEN NEW.item_id = 'import-b' BEGIN SELECT RAISE(ABORT, 'fixture rollback'); END;
        """);
        await expectLater(
          second.importBatchAtomically(
            vaultId: created.vaultId,
            entries: batch,
          ),
          throwsStateError,
        );
        expect(await db.query('attachments'), isEmpty);
        expect((await db.query('items')).single['id'], rustCreated.id);
        expect(await db.query('sync_outbox'), beforeBatch);
        await db.execute('DROP TRIGGER reject_second_attachment');
        expect(
          await second.importBatchAtomically(
            vaultId: created.vaultId,
            entries: batch,
          ),
          2,
        );
        final imported = second.getItemById('import-a')!;
        expect(
          await first.readAttachmentBytes(
            imported.payload.attachments.single.id,
          ),
          payload,
        );
        await database.close();
        expect((await db.query('sync_outbox')).length, beforeBatch.length + 2);
      },
    );

    test('Rust restores a Dart backup and rolls back every table if an attachment fails', () async {
      final dir = await Directory.systemTemp.createTemp(
        'safecode-rust-restore-',
      );
      addTearDown(() => dir.delete(recursive: true));
      VaultDatabase storage(String name, {bool native = false}) {
        final result = VaultDatabase(
          customPath: '${dir.path}/$name.db',
          databaseFactoryOverride: databaseFactoryFfi,
          useRustItems: native,
        );
        addTearDown(result.close);
        return result;
      }

      final sourceDb = storage('source');
      final targetDb = storage('target', native: true);
      final source = VaultRepository(database: sourceDb, crypto: dart);
      final target = VaultRepository(database: targetDb, crypto: rust);
      addTearDown(source.lock);
      addTearDown(target.lock);
      const password = 'Synthetic backup test fixture';
      Future<void> init(VaultRepository repo, String name) =>
          repo.initializeNewVault(
            masterPassword: password,
            defaultVaultName: name,
            enforceMinKdfParams: false,
            kdfParamsOverride: KdfParams(
              memoryKiB: 1024,
              iterations: 1,
              parallelism: 1,
              salt: Uint8List(32),
            ),
          );
      await init(source, 'Backup vault');
      await init(target, 'Existing vault');
      final sourceVault = source.defaultVault!.id;
      final parent = await source.createFolder(
        vaultId: sourceVault,
        name: 'Parent',
      );
      final child = await source.createFolder(
        vaultId: sourceVault,
        name: 'Child',
        parentId: parent.id,
      );
      final item = await source.createItem(
        type: VaultItemType.websiteLogin,
        payload: const VaultItemPayload(title: 'Backup item'),
        folderId: child.id,
      );
      final bytes = Uint8List.fromList([0, 1, 2, 128, 255]);
      await source.addAttachment(
        itemId: item.id,
        fileName: 'backup.bin',
        plaintextBytes: bytes,
      );
      final snapshot = await source.exportBackupSnapshot();

      final db = await targetDb.open();
      const tables = [
        'vaults',
        'folders',
        'items',
        'attachments',
        'sync_outbox',
      ];
      Future<List<int>> counts() async => [
        for (final table in tables)
          (await db.rawQuery('SELECT count(*) FROM $table'))
                  .single
                  .values
                  .single
              as int,
      ];
      final original = await counts();
      await db.execute("""
        CREATE TRIGGER fail_restored_blob BEFORE INSERT ON attachments
        BEGIN SELECT RAISE(ABORT, 'fixture restore failure'); END;
      """);
      await expectLater(
        target.restoreBackupSnapshot(snapshot),
        throwsStateError,
      );
      expect(await counts(), original);
      expect(target.vaults.single.name, 'Existing vault');
      expect(target.listFolders(), isEmpty);
      expect(target.listAllItems(), isEmpty);
      await db.execute('DROP TRIGGER fail_restored_blob');

      expect(await target.restoreBackupSnapshot(snapshot), 1);
      final restored = target.listAllItems().single;
      final folders = target.listFolders(vaultId: restored.vaultId);
      final restoredChild = folders.singleWhere(
        (folder) => folder.name == 'Child',
      );
      expect(
        restoredChild.parentId,
        folders.singleWhere((folder) => folder.name == 'Parent').id,
      );
      expect(restored.folderId, restoredChild.id);
      final attachment = restored.payload.attachments.single.id;
      expect(await target.hasAttachmentBlob(attachment), isTrue);
      expect(await target.readAttachmentBytes(attachment), bytes);
      expect(await target.hasAttachmentBlob('missing'), isFalse);
      await expectLater(
        target.readAttachmentBytes('missing'),
        throwsA(isA<SafeCodeCryptoException>()),
      );

      final synced = await target.ensureSyncedVault(
        id: 'synced-vault',
        name: 'Synced',
      );
      final renamed = await target.ensureSyncedVault(
        id: synced.id,
        name: 'Remote rename',
        updatedAt: synced.updatedAt.add(const Duration(days: 1)),
      );
      expect(renamed.name, 'Remote rename');
      await target.ensureSyncedFolder(
        id: 'remote-parent',
        vaultId: synced.id,
        name: 'Remote parent',
      );
      await target.ensureSyncedFolder(
        id: 'remote-folder',
        vaultId: synced.id,
        name: 'Remote folder',
      );
      final moved = await target.ensureSyncedFolder(
        id: 'remote-folder',
        vaultId: synced.id,
        name: 'Renamed folder',
        parentId: 'remote-parent',
      );
      expect(moved?.parentId, 'remote-parent');
      expect(moved?.name, 'Renamed folder');
      final remote = await target.createItem(
        type: VaultItemType.websiteLogin,
        payload: const VaultItemPayload(title: 'Synced item'),
        vaultId: synced.id,
        folderId: 'remote-folder',
      );
      await db.execute("""
        CREATE TRIGGER reject_folder_update BEFORE INSERT ON sync_outbox
        BEGIN SELECT RAISE(ABORT, 'fixture folder rollback'); END;
      """);
      await expectLater(
        target.applyDeletedFolderIds(['remote-folder']),
        throwsStateError,
      );
      expect(await target.listDeletedFolderIds(), isEmpty);
      expect(target.getItemById(remote.id)?.folderId, 'remote-folder');
      expect(
        (await db.query(
          'folders',
          where: 'id = ?',
          whereArgs: ['remote-folder'],
        )).length,
        1,
      );
      await db.execute('DROP TRIGGER reject_folder_update');
      await target.applyDeletedFolderIds([
        'remote-folder',
        'previously-unknown',
      ]);
      expect(await target.listDeletedFolderIds(), {
        'remote-folder',
        'previously-unknown',
      });
      expect(target.getItemById(remote.id)?.folderId, isNull);

      await target.applyDeletedVaultIds([synced.id]);
      expect(await target.listDeletedVaultIds(), {synced.id});
      expect(await target.listPurgedItemIds(), contains(remote.id));
      expect(target.getItemById(remote.id), isNull);
      expect(
        await db.query(
          'sync_outbox',
          where: 'entity_id = ?',
          whereArgs: [remote.id],
        ),
        isEmpty,
      );

      target.lock();
      await targetDb.close();
      final oldReader = VaultRepository(
        database: storage('target'),
        crypto: dart,
      );
      addTearDown(oldReader.lock);
      await oldReader.unlock(password, enforceMinKdfParams: false);
      expect(oldReader.listAllItems().single.payload.title, 'Backup item');
      expect(await oldReader.readAttachmentBytes(attachment), bytes);
    });

    test(
      'Rust SafeInCloud parsing preserves Dart XML and CSV credential mapping',
      () {
        const xml =
            '<database xmlns:x="urn:test">'
            '<label id="l" name="@string/business_label"/>'
            '<card id="sample" title="A &amp; B" star="true" color="blue" time_stamp="1710000000" created="2020-01-01T00:00:00Z">'
            '<label_id>l</label_id><folder>工作</folder><x:field type="password">ignored</x:field>'
            '<field type="login">用户</field>'
            '<field type="password">one\r\ntwo<![CDATA[<&>]]>&#13;end</field>'
            '<field type="password" name="backup">keep protected</field>'
            '<field type="pin">0042</field><notes>first</notes><field type="note">second</field>'
            '<field name="Custom" type="unknown">保留</field>'
            '<field name="Custom" type="unknown">最后</field>'
            '<history><revision date="2022-01-01T00:00:00Z"><field type="password">previous</field></revision></history>'
            '<file name="../sample.bin"><data>AAH-_w%3D%3D</data></file>'
            '<file name="missing-padding.bin"><data>AAH-_w</data></file>'
            '<image name="invalid.png"><data>???</data></image>'
            '</card></database>';
        final expected = SicXmlCsvParser.parseXml(xml, useRust: false);
        final parsed = SicXmlCsvParser.parseXml(xml, useRust: true);
        final card = parsed.cards.single;
        expect(parsed.labels, expected.labels);
        expect(card.isFavorite, isTrue);
        Map<String, dynamic> withoutFieldIds(VaultItemPayload payload) =>
            payload.toJson()
              ..['customFields'] = [
                for (final field in payload.customFields)
                  field.toJson()..remove('id'),
              ];
        final referenceCard = expected.cards.single;
        expect(
          withoutFieldIds(card.payload),
          withoutFieldIds(referenceCard.payload),
        );
        expect(parsed.warnings, expected.warnings);
        expect(card.createdAt, referenceCard.createdAt);
        expect(card.updatedAt, referenceCard.updatedAt);
        expect(card.itemType, referenceCard.itemType);
        expect(card.payload.customFields.map((field) => field.isProtected), [
          true,
          true,
        ]);
        expect(card.payload.password, 'one\r\ntwo<&>\rend');
        expect(
          card.unmappedFieldNames,
          expected.cards.single.unmappedFieldNames,
        );
        expect(
          card.attachments.single.fileName,
          expected.cards.single.attachments.single.fileName,
        );
        expect(card.attachments.single.bytes, [0, 1, 254, 255]);

        const csv =
            '\uFEFF额外,标题,用户名,密码,备注,网址,标签,OTP,额外\r\n'
            'before,Example,用户,secret,"first\r\n""second""",,"a;b,a",,after\r\n'
            ',,,,,https://example.invalid,,,\r\n'
            ',信用卡,,,,https://bank.invalid,,,\r\n'
            ',,,,,,,otpauth://totp/Sample,\r\n'
            ',,,,,,,,\r\n'
            ',,,,note only,,,,\r\n';
        final dartCsv = SicXmlCsvParser.parseCsv(csv, useRust: false).cards;
        final rustCsv = SicXmlCsvParser.parseCsv(csv, useRust: true).cards;
        Map<String, dynamic> withoutGeneratedId(VaultItemPayload payload) =>
            payload.toJson()..remove('importSourceId');
        expect(rustCsv.length, dartCsv.length);
        for (var index = 0; index < dartCsv.length; index++) {
          final actual = rustCsv[index];
          final reference = dartCsv[index];
          expect(
            withoutGeneratedId(actual.payload),
            withoutGeneratedId(reference.payload),
          );
          expect(actual.itemType, reference.itemType);
          expect(actual.unmappedFieldNames, reference.unmappedFieldNames);
          expect(actual.payload.importSourceId, 'sic-csv:${actual.sourceUuid}');
        }
        expect(rustCsv.first.payload.notes, 'first\r\n"second"');
        expect(rustCsv.first.payload.extraFields['额外'], 'after');
        expect(rustCsv.last.title, '导入条目 #6');
        expect(
          () => SicXmlCsvParser.parseCsv('Title', useRust: true),
          throwsException,
        );
      },
    );

    test(
      'Rust SafeInCloud detects and merges the same duplicates as Dart',
      () async {
        final directory = await Directory.systemTemp.createTemp(
          'safecode-sic-merge-',
        );
        addTearDown(() => directory.delete(recursive: true));
        final db = VaultDatabase(
          customPath: directory.uri.resolve('vault.db').toFilePath(),
          databaseFactoryOverride: databaseFactoryFfi,
          useRustItems: true,
        );
        addTearDown(db.close);
        final repo = VaultRepository(database: db, crypto: rust);
        addTearDown(repo.lock);
        await repo.initializeNewVault(
          masterPassword: 'Synthetic import merge test',
          enforceMinKdfParams: false,
          kdfParamsOverride: KdfParams(
            memoryKiB: 1024,
            iterations: 1,
            parallelism: 1,
            salt: Uint8List(32),
          ),
        );
        final dartVault = repo.defaultVault!.id;
        final rustVault = (await repo.createVault('Native merge')).id;
        Future<void> seed(String vault) async {
          await repo.createItem(
            vaultId: vault,
            type: VaultItemType.websiteLogin,
            payload: const VaultItemPayload(
              title: 'Local source match',
              importSourceId: 'sic:origin',
              username: 'local-user',
              notes: 'old notes',
              password: 'local value',
              tags: ['local', 'shared'],
              extraFields: {'Shared (custom)': 'local', 'Local': 'retained'},
              customFields: [
                CustomField(id: 'old', label: 'Local code', value: '0042'),
              ],
            ),
          );
          await repo.createItem(
            vaultId: vault,
            type: VaultItemType.websiteLogin,
            payload: const VaultItemPayload(
              title: '  Remote title ',
              username: ' USER ',
              urls: ['https://Example.invalid:443/local'],
            ),
          );
        }

        await seed(dartVault);
        await seed(rustVault);
        final parsed = SicXmlCsvParser.parseXml('''
        <database>
          <card id="origin" title="Remote title" star="true">
            <field type="login">user</field><field type="password">remote value</field>
            <field type="url">https://example.invalid/remote</field>
            <field type="email">test@example.invalid</field><notes>new notes</notes>
            <folder>shared</folder><folder>imported</folder>
            <field name="Shared" type="custom">remote</field>
            <field name="New" type="custom">retained</field>
            <history><revision date="2020-01-01T00:00:00Z"><field type="password">old</field></revision></history>
          </card>
          <card id="new-id" title="Remote title">
            <field type="login">user</field><field type="url">http://example.invalid/second</field>
          </card>
        </database>
        ''', useRust: true);
        final stable = SicImporterService(repo, useRust: false);
        final native = SicImporterService(repo, useRust: true);
        Map<String, String> matches(SicImporterService service, String vault) =>
            service
                .detectDuplicates(targetVaultId: vault, cards: parsed.cards)
                .map((key, item) => MapEntry(key, item.payload.title));
        final expected = matches(stable, dartVault);
        expect(expected, {
          'origin': 'Local source match',
          'new-id': '  Remote title ',
        });
        expect(matches(native, rustVault), expected);
        Future<SicMigrationReport> merge(
          SicImporterService service,
          String vault,
        ) => service.executeImport(
          targetVaultId: vault,
          parsed: parsed,
          selectedSourceUuids: {'origin'},
          duplicateStrategy: DuplicateStrategy.merge,
        );
        expect((await merge(stable, dartVault)).mergedCount, 1);
        expect((await merge(native, rustVault)).mergedCount, 1);
        VaultItem mergedItem(String vault) => repo
            .listAllItems(vaultId: vault)
            .singleWhere((item) => item.payload.importSourceId == 'sic:origin');
        final actual = mergedItem(rustVault);
        String payloadWithoutSeedTimestamp(VaultItem item) {
          final data = item.payload.toJson();
          data['passwordHistory'] = [
            for (final entry in item.payload.passwordHistory)
              if (entry.password == 'old')
                entry.toJson()
              else
                {'password': entry.password},
          ];
          return jsonEncode(data);
        }

        expect(
          payloadWithoutSeedTimestamp(actual),
          payloadWithoutSeedTimestamp(mergedItem(dartVault)),
        );
        expect(actual.isFavorite, isTrue);
        expect(actual.payload.password, 'local value');
        expect(actual.payload.extraFields.keys, [
          'Shared (custom)',
          'New (custom)',
          'Local',
        ]);
      },
    );

    test('SafeInCloud decodes a Dart-produced v1 fixture and rejects an excessive output', () async {
      const xml = '<database><card><name>合成样本</name></card></database>';
      const password = 'synthetic-import-password';
      final file = await SicDbCodec.encodeNativeDbForTest(
        xmlContent: xml,
        masterPassword: password,
      );
      final key = Uint8List.fromList(utf8.encode(password));
      final result = bridge.decryptSafeInCloud(file, key, 4096);
      expect(result.status, 0);
      expect(utf8.decode(result.xml!), xml);
      expect(bridge.decryptSafeInCloud(file, key, 4).status, 5);
      expect(
        bridge.decryptSafeInCloud(file, Uint8List.fromList([0]), 4096).status,
        isNot(0),
      );
    });

    test(
      'Rust parses 1Password archives without moving field mapping to Dart',
      () {
        final exportData = utf8.encode(
          jsonEncode({
            'accounts': [
              {
                'vaults': [
                  {
                    'attrs': {'name': 'Rust Vault'},
                    'items': [
                      {
                        'uuid': 'rust-item',
                        'categoryUuid': '001',
                        'favIndex': 1,
                        'createdAt': 1700000000,
                        'overview': {
                          'title': 'Rust Login',
                          'url': 'https://example.com',
                        },
                        'details': {
                          'loginFields': [
                            {'designation': 'username', 'value': 'alice'},
                            {'designation': 'password', 'value': 'secret'},
                          ],
                          'passwordHistory': [
                            {'value': 'older-secret', 'time': 1690000000},
                          ],
                          'sections': [
                            {
                              'fields': [
                                {
                                  'title': 'certificate',
                                  'value': {
                                    'file': {
                                      'documentId': 'doc-rust',
                                      'fileName': 'certificate.pem',
                                    },
                                  },
                                },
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
          }),
        );
        final attachment = Uint8List.fromList(
          List.generate(64, (index) => (index * 13) & 0xff),
        );
        final archive = Archive()
          ..addFile(ArchiveFile.bytes('export.data', exportData))
          ..addFile(
            ArchiveFile.bytes('files/doc-rust__certificate.pem', attachment),
          );
        final parsed = OnePuxImporter.parseBytes(
          Uint8List.fromList(ZipEncoder().encode(archive)),
        );
        expect(parsed.vaultNames, ['Rust Vault']);
        final item = parsed.items.single;
        expect(item.payload.username, 'alice');
        expect(item.payload.password, 'secret');
        expect(item.payload.passwordHistory.single.password, 'older-secret');
        expect(item.payload.importSourceId, '1pux:rust-item');
        expect(item.attachments.single.bytes, attachment);
        expect(item.attachments.single.mimeType, 'application/x-pem-file');
      },
    );
  });
}
