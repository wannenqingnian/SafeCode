import 'package:connectivity_plus/connectivity_plus.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/security/android_security_service.dart';
import 'package:safecode/core/state/vault_providers.dart';
import 'package:safecode/core/update/update_service.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:safecode/features/generator/generator_preferences.dart';

class OfflineUpdateService extends UpdateService {
  @override
  Future<UpdateCheckResult> checkForUpdate({
    String current = UpdateService.currentVersion,
  }) async => UpdateCheckResult(
    currentVersion: current,
    latestVersion: current,
    hasUpdate: false,
    releaseUrl: '',
    releaseNotes: '',
  );
}

class InMemoryGeneratorPreferencesStore extends GeneratorPreferencesStore {
  GeneratorPreferences stored = const GeneratorPreferences();

  @override
  Future<GeneratorPreferences> load({bool editor = false}) async => stored;

  @override
  void save(GeneratorPreferences preferences, {bool editor = false}) {
    stored = preferences;
  }
}

class TestVaultSessionNotifier extends VaultSessionNotifier {
  TestVaultSessionNotifier(List<VaultItem> items)
    : super(
        VaultRepository(database: VaultDatabase(), crypto: DartCryptoEngine()),
        AndroidSecurityService(),
      ) {
    state = VaultSessionState(status: VaultAuthStatus.unlocked, items: items);
  }

  @override
  Future<void> checkStatus() async {}

  @override
  Future<void> recordItemViewed(String itemId) async {}

  @override
  Future<void> softDelete(String id) async {
    final now = DateTime.now().toUtc();
    state = state.copyWith(
      items: [
        for (final item in state.items)
          if (item.id == id) item.copyWith(deletedAt: now) else item,
      ],
    );
  }

  @override
  Future<void> restore(String id) async {
    state = state.copyWith(
      items: [
        for (final item in state.items)
          if (item.id == id) item.copyWith(clearDeletedAt: true) else item,
      ],
    );
  }
}

// Replace platform-backed storage, timers and network sources in widget tests.
List<Override> offlineWidgetOverrides({UpdateService? updateService}) => [
  vaultDatabaseProvider.overrideWithValue(_WidgetTestDatabase()),
  autoSyncConnectivityProvider.overrideWith(
    (_) => Stream<List<ConnectivityResult>>.value(
      const [ConnectivityResult.wifi],
    ),
  ),
  updateCheckServiceProvider.overrideWithValue(
    updateService ?? OfflineUpdateService(),
  ),
  generatorPreferencesProvider.overrideWithValue(
    InMemoryGeneratorPreferencesStore(),
  ),
];

class _WidgetTestDatabase extends VaultDatabase {
  @override
  Future<Never> open() async =>
      throw UnsupportedError('Widget test has no SQLite database');
}

void isolatedWidgetTest(String name, WidgetTesterCallback body) {
  testWidgets(name, (tester) async {
    try {
      await body(tester);
    } finally {
      // Dispose mounted routes/providers while test mocks are still installed.
      await tester.pumpWidget(const SizedBox.shrink());
      // Let package timers started by a screen observe teardown before the next
      // widget test shares the same process.
      await tester.pump(const Duration(seconds: 1));
    }
  });
}
