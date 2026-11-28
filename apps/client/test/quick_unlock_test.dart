import 'dart:typed_data';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/security/session_quick_unlock.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() => FlutterSecureStorage.setMockInitialValues({}));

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
      password: 'abcd' '-reminder-fixture',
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
        settings: const ClientSecuritySettings(
          passwordPrefix: true,
          hello: true,
        ),
        userKey: key,
        password: '🦋bcd-rest-of-fixture',
      );

      final reopened = QuickUnlockStore(crypto);
      await reopened.load('vault-A');
      expect(reopened.hasPrefix, isTrue);
      expect(await reopened.usePrefix('🦋bcd'), key);
      expect(await reopened.useVerifiedHello(), key);

      final differentVault = QuickUnlockStore(crypto);
      await differentVault.load('vault-B');
      expect(differentVault.hasPrefix, isFalse);
      expect(await differentVault.useVerifiedHello(), isNull);
    },
  );

  test(
    'Prefix attempt limit survives closing the app and keeps Hello available',
    () async {
      final crypto = DartCryptoEngine();
      final key = Uint8List.fromList(List.generate(32, (i) => i));
      final first = QuickUnlockStore(crypto);
      await first.load('vault-A');
      await first.configure(
        settings: const ClientSecuritySettings(
          passwordPrefix: true,
          hello: true,
        ),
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
      expect(await reopened.useVerifiedHello(), key);
    },
  );
}
