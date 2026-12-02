import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/widgets.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/security/android_security_service.dart';
import 'package:safecode/core/security/session_quick_unlock.dart';
import 'package:safecode/core/state/vault_providers.dart';
import 'package:safecode/core/sync/sync_client.dart';
import 'package:safecode/core/sync/sync_config_store.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

class _SlowSyncSettingsDatabase extends VaultDatabase {
  _SlowSyncSettingsDatabase()
    : super(
        customPath: inMemoryDatabasePath,
        databaseFactoryOverride: databaseFactoryFfi,
      );

  final syncReadStarted = Completer<void>();
  final finishSyncRead = Completer<void>();

  @override
  Future<Map<String, String>> readMetadata(DatabaseExecutor db, {String? key}) async {
    if (key != null && key != 'app_preferences_v1') {
      syncReadStarted.complete();
      await finishSyncRead.future;
    }
    return super.readMetadata(db, key: key);
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() => FlutterSecureStorage.setMockInitialValues({}));

  Future<VaultDatabase> openTestDatabase() async {
    sqfliteFfiInit();
    final dir = await Directory.systemTemp.createTemp('safecode-prefs-');
    addTearDown(() => dir.delete(recursive: true));
    final database = VaultDatabase(
      customPath: '${dir.path}/vault.db',
      databaseFactoryOverride: databaseFactoryFfi,
      useRustItems: const bool.fromEnvironment('SAFECODE_RUST_BETA'),
    );
    addTearDown(database.close);
    return database;
  }

  test('Saved glass theme is available while sync settings are still loading', () async {
    sqfliteFfiInit();
    final database = _SlowSyncSettingsDatabase();
    addTearDown(database.close);
    final db = await database.open();
    await database.writeMetadata(db, 'app_preferences_v1', '{"liquidGlass":true}');
    final theme = AppThemeNotifier(AndroidSecurityService(), database);
    addTearDown(theme.dispose);
    late AppThemeState current;
    addTearDown(theme.addListener((value) => current = value));

    try {
      await database.syncReadStarted.future;
      expect(current.liquidGlass, isTrue);
    } finally {
      database.finishSyncRead.complete();
      await theme.settingsLoaded;
    }
  });

  test('Language, sidebar and group preferences survive reopening', () async {
    final database = await openTestDatabase();
    final first = AppThemeNotifier(AndroidSecurityService(), database);
    await first.setLocale(const Locale('en', 'US'));
    await first.toggleVaultPanel('navigation');
    await first.toggleVaultPanel('section:常用');
    first.dispose();

    final reopened = AppThemeNotifier(AndroidSecurityService(), database);
    addTearDown(reopened.dispose);
    late AppThemeState current;
    final unsubscribe = reopened.addListener((value) => current = value);
    await reopened.toggleVaultPanel('details');
    expect(current.locale, const Locale('en', 'US'));
    expect(current.collapsedVaultPanels, {
      'navigation',
      'section:常用',
      'details',
    });
    await reopened.toggleVaultPanel('section:常用');
    expect(current.collapsedVaultPanels, {'navigation', 'details'});
    unsubscribe();
  });

  test(
    'Legacy cloud secrets migrate out of SQLite without losing configuration',
    () async {
      final database = await openTestDatabase();
      final db = await database.open();
      const key = 'cloud_sync_config_v1';
      const config = SyncConfig(
        provider: CloudSyncProvider.webdav,
        serverUrl: 'https://example.invalid/dav',
        password: 'webdav-fixture',
        accessToken: 'access-fixture',
        refreshToken: 'refresh-fixture',
      );
      await db.insert('local_meta', {
        'key': key,
        'value': jsonEncode(config.toJson()),
      });
      final store = SyncConfigStore(database);
      expect((await store.load())?.toJson(), config.toJson());
      final rows = await db.query(
        'local_meta',
        where: 'key = ?',
        whereArgs: [key],
      );
      expect(rows.single['value'], 'secure_storage_v1');
      expect(
        (await SyncConfigStore(database).load())?.toJson(),
        config.toJson(),
      );
      await store.clear();
      await expectLater(store.load(), throwsStateError);
    },
  );

  test('The reminder becomes due again without a change to the quick unlock record', () async {
    sqfliteFfiInit();
    final database = VaultDatabase(
      customPath: inMemoryDatabasePath,
      databaseFactoryOverride: databaseFactoryFfi,
    );
    addTearDown(database.close);
    final crypto = DartCryptoEngine();
    final repo = VaultRepository(database: database, crypto: crypto);
    final store = QuickUnlockStore(crypto);
    final key = Uint8List.fromList(List.generate(32, (i) => i));
    await store.load('vault-A');
    await store.configure(
      settings: const ClientSecuritySettings(passwordPrefix: true),
      userKey: key,
      password:
          'abcd'
          '-reminder-fixture',
    );
    await repo.updatePasswordReminder();
    expect(await repo.updatePasswordReminder(dueAfterDays: 10), isFalse);

    final handle = await database.open();
    await handle.update(
      'local_meta',
      {
        'value': DateTime.now()
            .subtract(const Duration(days: 11))
            .toIso8601String(),
      },
      where: 'key = ?',
      whereArgs: ['password_reminder_at'],
    );
    expect(await repo.updatePasswordReminder(dueAfterDays: 10), isTrue);
    expect(await repo.updatePasswordReminder(dueAfterDays: 10), isFalse);
    expect(await store.usePrefix('abcd'), key);
  });

  test(
    'A reopened vault can use its prefix, but a different vault cannot',
    () async {
      final crypto = DartCryptoEngine();
      final key = Uint8List.fromList(List.generate(32, (i) => i));
      final first = QuickUnlockStore(crypto);
      await first.load('vault-A');
      await first.configure(
        settings: const ClientSecuritySettings(passwordPrefix: true),
        userKey: key,
        password: '🦋bcd-rest-of-fixture',
      );

      const storage = FlutterSecureStorage();
      const storageKey = 'safecode.quick_unlock.v1';
      final oldRecord =
          jsonDecode((await storage.read(key: storageKey))!) as Map;
      oldRecord['helloKey'] = base64Encode(key);
      await storage.write(key: storageKey, value: jsonEncode(oldRecord));

      final reopened = QuickUnlockStore(DartCryptoEngine.appDefault());
      await reopened.load('vault-A');
      expect(
        (await storage.read(key: storageKey))!,
        isNot(contains('helloKey')),
      );
      expect(reopened.hasPrefix, isTrue);
      expect(await reopened.usePrefix('🦋bcd'), key);
      await reopened.configure(
        settings: const ClientSecuritySettings(passwordPrefix: true),
        userKey: key,
        password: '🦋xyz-rest-of-fixture',
      );
      await first.load('vault-A');
      expect(await first.usePrefix('🦋xyz'), key);
      expect(await first.usePrefix('🦋bcd'), isNull);

      final differentVault = QuickUnlockStore(crypto);
      await differentVault.load('vault-B');
      expect(differentVault.hasPrefix, isFalse);
    },
  );

  test('Prefix attempt limit survives closing the app', () async {
    final crypto = DartCryptoEngine.appDefault();
    final key = Uint8List.fromList(List.generate(32, (i) => i));
    final first = QuickUnlockStore(crypto);
    await first.load('vault-A');
    await first.configure(
      settings: const ClientSecuritySettings(passwordPrefix: true),
      userKey: key,
      password: 'abcd-attempt-fixture',
    );
    for (var i = 0; i < 3; i++) {
      final reopened = QuickUnlockStore(crypto);
      await reopened.load('vault-A');
      expect(await reopened.usePrefix('zzzz'), isNull);
    }

    final reopened = QuickUnlockStore(crypto);
    await reopened.load('vault-A');
    expect(reopened.hasPrefix, isFalse);
    expect(await reopened.usePrefix('abcd'), isNull);
  });
}
