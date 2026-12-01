import 'dart:async';

import 'package:connectivity_plus/connectivity_plus.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/security/android_security_service.dart';
import 'package:safecode/core/state/vault_providers.dart';
import 'package:safecode/core/sync/cloud_sync_engine.dart';
import 'package:safecode/core/sync/sync_client.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:safecode/features/sync/sync_devices_screen.dart';
import 'package:sqflite/sqflite.dart';

class _UnopenedDatabase extends VaultDatabase {
  @override
  Future<Database> open() async =>
      throw StateError('No disk needed for this test');
}

class _Theme extends AppThemeNotifier {
  _Theme(SyncConfig config)
    : super(AndroidSecurityService(), _UnopenedDatabase()) {
    state = state.copyWith(syncConfig: config);
  }

  @override
  Future<void> updateSyncConfig(SyncConfig Function(SyncConfig) update) async {
    state = state.copyWith(syncConfig: update(state.syncConfig));
  }
}

class _Vault extends VaultSessionNotifier {
  _Vault()
    : super(
        VaultRepository(database: VaultDatabase(), crypto: DartCryptoEngine()),
        AndroidSecurityService(),
      ) {
    setStatus(VaultAuthStatus.locked);
  }

  void setStatus(VaultAuthStatus status) =>
      state = VaultSessionState(status: status);

  @override
  void refreshAll() {}
}

class _SyncEngine extends Fake implements CloudSyncEngine {
  int calls = 0;

  @override
  Future<CloudSyncReport> syncNow(
    SyncConfig config, {
    String? masterPasswordOverride,
    String? previousCloudPassword,
    bool forceOverwriteRemote = false,
  }) async => CloudSyncReport(
    pulledNew: 0,
    pulledUpdated: 0,
    pushedCount: 0,
    conflictCopiesCreated: 0,
    rollbackGuarded: false,
    newVaultRevision: ++calls,
    syncedAt: DateTime.now().toUtc(),
  );
}

void main() {
  testWidgets(
    'automatic sync settings save without replacing the cloud connection',
    (tester) async {
      const config = SyncConfig(
        provider: CloudSyncProvider.webdav,
        serverUrl: 'https://example.com',
        autoSyncEnabled: true,
      );
      final theme = _Theme(config);
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            appThemeProvider.overrideWith((_) => theme),
            autoSyncConnectivityProvider.overrideWith(
              (_) => Stream<List<ConnectivityResult>>.value(
                const [ConnectivityResult.wifi],
              ),
            ),
          ],
          child: const MaterialApp(home: SyncDevicesScreen()),
        ),
      );
      final autoSync = find.text('自动同步');
      await tester.scrollUntilVisible(
        autoSync,
        220,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.tap(autoSync);
      await tester.pumpAndSettle();
      final interval = find.byType(DropdownButton<int>);
      await tester.ensureVisible(interval);
      tester.widget<DropdownButton<int>>(interval).onChanged!(15);
      await tester.pumpAndSettle();
      final current = ProviderScope.containerOf(tester.element(autoSync))
          .read(appThemeProvider)
          .syncConfig;
      expect(current.autoSyncIntervalMinutes, 15);
      expect(current.serverUrl, config.serverUrl);
      expect(find.text('启动后同步一次'), findsOneWidget);
    },
  );

  test('automatic sync policies survive storage and older configurations load safely', () {
    final legacy = SyncConfig.fromJson({'autoSyncEnabled': true});
    expect(legacy.autoSyncOnStartup, isTrue);
    expect(legacy.autoSyncOnChange, isTrue);
    expect(legacy.autoSyncOnResume, isTrue);
    expect(legacy.autoSyncIntervalMinutes, 0);

    final updated = legacy.copyWith(
      autoSyncOnStartup: false,
      autoSyncOnChange: false,
      autoSyncOnResume: false,
      autoSyncIntervalMinutes: 15,
      wifiOnlyAutoSync: false,
    );
    expect(SyncConfig.fromJson(updated.toJson()).toJson(), updated.toJson());
  });

  testWidgets(
    'startup sync runs once, timers honor the foreground and network switches',
    (tester) async {
      final network = StreamController<List<ConnectivityResult>>.broadcast();
      final engine = _SyncEngine();
      final vault = _Vault();
      final theme = _Theme(
        SyncConfig(
          provider: CloudSyncProvider.webdav,
          serverUrl: 'https://example.com',
          autoSyncEnabled: true,
          autoSyncOnChange: false,
          autoSyncOnResume: false,
          autoSyncIntervalMinutes: 1,
          lastSyncAt: DateTime.now().toUtc(),
        ),
      );
      final container = ProviderContainer(
        overrides: [
          appThemeProvider.overrideWith((_) => theme),
          vaultSessionProvider.overrideWith((_) => vault),
          cloudSyncEngineProvider.overrideWithValue(engine),
          autoSyncConnectivityProvider.overrideWith((_) => network.stream),
        ],
      );
      try {
        final controller = container.read(autoSyncProvider.notifier);
        controller.setForeground(true);
        await tester.pump();
        network.add([ConnectivityResult.mobile]);
        vault.setStatus(VaultAuthStatus.unlocked);
        await tester.pump();
        expect(engine.calls, 0);

        network.add([ConnectivityResult.wifi]);
        await tester.pump();
        expect(engine.calls, 1);

        vault.setStatus(VaultAuthStatus.locked);
        vault.setStatus(VaultAuthStatus.unlocked);
        controller.scheduleDebouncedSync(delay: const Duration(seconds: 1));
        await tester.pump(const Duration(seconds: 59));
        expect(engine.calls, 1);
        await tester.pump(const Duration(seconds: 1));
        expect(engine.calls, 2);

        controller.setForeground(false);
        await tester.pump(const Duration(minutes: 2));
        expect(engine.calls, 2);
        controller.setForeground(true);
        await tester.pump();
        network.add([ConnectivityResult.ethernet]);
        await tester.pump();
        expect(engine.calls, 2);
        await tester.pump(const Duration(minutes: 1));
        expect(engine.calls, 3);

        await theme.updateSyncConfig(
          (cfg) => cfg.copyWith(autoSyncEnabled: false),
        );
        await tester.pump(const Duration(minutes: 2));
        expect(engine.calls, 3);
      } finally {
        container.dispose();
        unawaited(network.close());
      }
    },
  );
}
