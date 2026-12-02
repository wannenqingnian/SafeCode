import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/l10n/app_strings.dart';
import 'package:safecode/core/security/android_security_service.dart';
import 'package:safecode/core/state/vault_providers.dart';
import 'package:safecode/core/update/update_service.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/features/auth/setup_unlock_screen.dart';
import 'package:safecode/features/generator/generator_screen.dart';
import 'package:safecode/features/home/home_shell.dart';
import 'package:safecode/features/settings/passkey_settings_screen.dart';
import 'package:safecode/features/settings/settings_screen.dart';
import 'package:safecode/features/sync/sync_devices_screen.dart';

import 'support/widget_fixtures.dart';

class _AutoBiometricNotifier extends TestVaultSessionNotifier {
  _AutoBiometricNotifier() : super([]) {
    state = const VaultSessionState(
      status: VaultAuthStatus.locked,
      preferredUnlockMethod: 'biometric',
      biometricEnrolled: true,
    );
  }

  int attempts = 0;

  void simulateSuccessfulUnlock() =>
      state = state.copyWith(status: VaultAuthStatus.unlocked);

  @override
  Future<bool> unlockWithBiometric() async {
    attempts++;
    return false;
  }
}

class _UpdateEnabledTheme extends AppThemeNotifier {
  _UpdateEnabledTheme(VaultDatabase database)
    : super(AndroidSecurityService(), database) {
    state = state.copyWith(autoCheckUpdates: true);
  }
}

class _AvailableUpdate extends UpdateService {
  int requests = 0;

  @override
  Future<UpdateCheckResult> checkForUpdate({
    String current = UpdateService.currentVersion,
  }) async {
    requests++;
    return UpdateCheckResult(
      currentVersion: current,
      latestVersion: '9.9.9',
      hasUpdate: true,
      releaseUrl: UpdateService.releasesPageUrl,
      releaseNotes: 'Test release notes',
    );
  }
}

void main() {
  isolatedWidgetTest('Language changes translate headings and settings rows', (
    tester,
  ) async {
    final locale = ValueNotifier(const Locale('en', 'US'));
    addTearDown(locale.dispose);
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          ...offlineWidgetOverrides(),
          vaultSessionProvider.overrideWith(
            (_) => TestVaultSessionNotifier([]),
          ),
        ],
        child: ValueListenableBuilder<Locale>(
          valueListenable: locale,
          builder: (_, value, _) => MaterialApp(
            locale: value,
            supportedLocales: AppStrings.supportedLocales,
            localizationsDelegates: const [
              AppStrings.delegate,
              GlobalMaterialLocalizations.delegate,
              GlobalWidgetsLocalizations.delegate,
              GlobalCupertinoLocalizations.delegate,
            ],
            home: const SettingsScreen(),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Settings'), findsOneWidget);
    expect(find.text('Data & Sync'), findsOneWidget);
    tester.view.physicalSize = const Size(360, 780);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpAndSettle();
    final authentication = find.text('Authentication');
    await tester.scrollUntilVisible(
      authentication,
      120,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.tap(authentication);
    await tester.pumpAndSettle();
    final quickUnlock = find.byType(DropdownButton<bool>);
    expect(
      tester.getTopLeft(quickUnlock).dy,
      greaterThan(tester.getBottomLeft(find.text('Quick unlock')).dy),
    );
    await tester.ensureVisible(quickUnlock);
    await tester.tap(quickUnlock);
    await tester.pumpAndSettle();
    await tester.tap(find.text('First Four Characters of Master Password').last);
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Please unlock with a complete master password of at least eight characters before enabling quick unlock.',
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
    tester.view.resetPhysicalSize();
    tester.view.resetDevicePixelRatio();
    await tester.pumpAndSettle();
    final about = find.text('About & Updates');
    await tester.scrollUntilVisible(
      about,
      200,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.tap(about);
    await tester.pumpAndSettle();
    expect(find.text('Check for Updates Automatically'), findsOneWidget);
    locale.value = const Locale('zh', 'TW');
    await tester.pumpAndSettle();
    expect(find.text('設定'), findsOneWidget);
    expect(find.text('關於與更新'), findsOneWidget);
    expect(find.text('自動檢查更新'), findsOneWidget);
  });

  isolatedWidgetTest('Automatic update opens the release dialog once', (
    tester,
  ) async {
    final update = _AvailableUpdate();
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          ...offlineWidgetOverrides(updateService: update),
          vaultSessionProvider.overrideWith(
            (_) => TestVaultSessionNotifier([]),
          ),
          appThemeProvider.overrideWith(
            (ref) => _UpdateEnabledTheme(ref.read(vaultDatabaseProvider)),
          ),
        ],
        child: const MaterialApp(home: HomeShell()),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsOneWidget);
    expect(find.text('发现新版本 v9.9.9'), findsOneWidget);
    expect(find.text('Test release notes'), findsOneWidget);
    await tester.tap(find.text('暂不更新'));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(update.requests, 1);
  });

  test('Card layout keeps custom labels and order across storage', () {
    const payload = VaultItemPayload(
      title: 'Example',
      username: 'tester',
      urls: ['https://example.com'],
      customFields: [CustomField(id: 'member', label: '会员号', value: '123')],
      fieldLayout: [
        (key: 'custom:0', label: '会员号'),
        (key: 'login', label: '账号'),
      ],
    );
    final restored = VaultItemPayload.fromJson(payload.toJson());
    expect(restored.displayFields.map((entry) => entry.field.label), [
      '会员号',
      '账号',
      '网址',
    ]);
    expect(restored.username, 'tester');
    expect(restored.displayFields.first.field.value, '123');
    expect(
      const VaultItemPayload(
        title: 'Legacy',
        username: 'old',
      ).displayFields.single.field.label,
      '账号',
    );
  });

  isolatedWidgetTest('Passkey setup stays available when the key list fails', (
    tester,
  ) async {
    const channel = MethodChannel('com.safecode.safecode/security');
    final messenger = tester.binding.defaultBinaryMessenger;
    var status = 'disabled';
    var settingsOpened = 0;
    messenger.setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'getPasskeyProviderStatus':
          if (status == 'unknown') {
            throw PlatformException(code: 'status_error');
          }
          return status;
        case 'listDevicePasskeys':
          throw PlatformException(code: 'fixture_error');
        case 'openPasskeyProviderSettings':
          settingsOpened++;
          return 'settings';
        default:
          return null;
      }
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          ...offlineWidgetOverrides(),
          vaultSessionProvider.overrideWith(
            (_) => TestVaultSessionNotifier([]),
          ),
        ],
        child: MaterialApp(
          home: PasskeySettingsScreen(security: AndroidSecurityService()),
        ),
      ),
    );
    await tester.pumpAndSettle();

    final enableButton = find.text('在系统中启用 SafeCode');
    expect(find.textContaining('无法读取通行密钥'), findsOneWidget);
    await tester.tap(enableButton);
    await tester.pumpAndSettle();
    expect(settingsOpened, 1);
    expect(find.textContaining('在系统设置中搜索'), findsOneWidget);

    status = 'unknown';
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    expect(find.textContaining('系统暂未提供通行密钥启用状态'), findsOneWidget);
    expect(find.text('打开系统通行密钥设置'), findsOneWidget);

    status = 'enabled';
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    expect(find.text('系统已启用 SafeCode。'), findsOneWidget);
    expect(enableButton, findsNothing);
    expect(find.text('管理系统通行密钥设置'), findsOneWidget);
  });

  isolatedWidgetTest(
    'Opening the locked app starts the last selected biometric method once',
    (tester) async {
      final notifier = _AutoBiometricNotifier();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            ...offlineWidgetOverrides(),
            vaultSessionProvider.overrideWith((ref) => notifier),
          ],
          child: const MaterialApp(home: SetupUnlockScreen(isSetupMode: false)),
        ),
      );
      await tester.pumpAndSettle();
      expect(notifier.attempts, 1);
      await tester.pump();
      expect(notifier.attempts, 1);
      notifier.simulateSuccessfulUnlock();
      notifier.lock();
      await tester.pumpAndSettle();
      expect(notifier.attempts, 2);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(notifier.attempts, 2);

      notifier.simulateSuccessfulUnlock();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      notifier.lock();
      await tester.pumpAndSettle();
      expect(notifier.attempts, 2);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(notifier.attempts, 3);
    },
  );

  isolatedWidgetTest('GeneratorScreen renders and switches modes cleanly', (
    WidgetTester tester,
  ) async {
    await tester.pumpWidget(
      ProviderScope(
        overrides: [...offlineWidgetOverrides()],
        child: const MaterialApp(home: GeneratorScreen()),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('密码生成器'), findsOneWidget);
    expect(find.text('随机密码'), findsOneWidget);
    expect(find.text('可读口令'), findsOneWidget);
    expect(find.text('PIN 码'), findsOneWidget);

    await tester.tap(find.text('PIN 码'));
    await tester.pumpAndSettle();
    expect(find.textContaining('PIN 长度'), findsOneWidget);
  });

  isolatedWidgetTest(
    'Settings groups collapse and About shows autofill sources',
    (tester) async {
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            ...offlineWidgetOverrides(),
            vaultSessionProvider.overrideWith(
              (_) => TestVaultSessionNotifier([]),
            ),
          ],
          child: const MaterialApp(home: SettingsScreen()),
        ),
      );
      await tester.pumpAndSettle();
      final section = find.text('关于与更新');
      await tester.scrollUntilVisible(
        section,
        200,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.pumpAndSettle();
      expect(find.text('关于 SafeCode'), findsNothing);
      await tester.tap(section);
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.text('关于 SafeCode').hitTestable(),
        120,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.tap(find.text('关于 SafeCode'));
      await tester.pumpAndSettle();
      expect(find.text('KeePassDX'), findsOneWidget);
      expect(find.text('Bitwarden Android'), findsOneWidget);
      expect(find.text('AndroidX Autofill'), findsOneWidget);
      expect(find.text('项目地址'), findsOneWidget);
      Navigator.of(tester.element(find.text('KeePassDX'))).pop();
      await tester.pumpAndSettle();
      await tester.ensureVisible(section);
      await tester.tap(section);
      await tester.pumpAndSettle();
      expect(find.text('关于 SafeCode'), findsNothing);
    },
  );

  isolatedWidgetTest(
    'Fresh setup onboarding and cloud restore render cleanly on narrow mobile',
    (WidgetTester tester) async {
      tester.view.physicalSize = const Size(360, 780);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            ...offlineWidgetOverrides(),
            vaultSessionProvider.overrideWith(
              (_) => TestVaultSessionNotifier(const []),
            ),
          ],
          child: const MaterialApp(home: SetupUnlockScreen(isSetupMode: true)),
        ),
      );
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(find.text('欢迎使用 SafeCode'), findsOneWidget);
      expect(find.text('创建新保险库'), findsOneWidget);
      expect(find.text('从云端恢复'), findsOneWidget);
      expect(find.text('从其他密码库导入'), findsOneWidget);

      await tester.tap(find.text('从云端恢复'));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(find.text('从云端恢复保险库'), findsOneWidget);
      expect(find.text('原设备 SafeCode 主密码'), findsOneWidget);
      expect(find.text('下一步：连接云端'), findsOneWidget);
      // 云端恢复只需输入一次原密码，不显示确认密码框
      expect(find.text('再次输入以确认主密码'), findsNothing);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            ...offlineWidgetOverrides(),
            vaultSessionProvider.overrideWith(
              (_) => TestVaultSessionNotifier(const []),
            ),
          ],
          child: const MaterialApp(
            home: SyncDevicesScreen(isRestoreFlow: true),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(find.text('从云端恢复'), findsOneWidget);
      expect(find.text('连接原设备云端网盘'), findsOneWidget);
      expect(find.text('本地离线'), findsNothing);
      await tester.scrollUntilVisible(
        find.text('立即从云端恢复'),
        200,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(find.text('立即从云端恢复'), findsOneWidget);
    },
  );
}
