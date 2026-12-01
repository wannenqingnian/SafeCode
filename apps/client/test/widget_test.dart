import 'package:connectivity_plus/connectivity_plus.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/security/android_security_service.dart';
import 'package:safecode/core/state/vault_providers.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:safecode/core/theme/liquid_glass.dart';
import 'package:safecode/core/update/update_service.dart';
import 'package:safecode/features/auth/setup_unlock_screen.dart';
import 'package:safecode/features/autofill/autofill_picker_screen.dart';
import 'package:safecode/features/generator/generator_screen.dart';
import 'package:safecode/features/generator/generator_preferences.dart';
import 'package:safecode/features/home/home_shell.dart';
import 'package:safecode/features/settings/passkey_settings_screen.dart';
import 'package:safecode/features/settings/settings_screen.dart';
import 'package:safecode/features/sync/sync_devices_screen.dart';
import 'package:safecode/features/vault/item_detail_screen.dart';
import 'package:safecode/features/vault/item_editor_screen.dart';
import 'package:safecode/main.dart';
import 'package:safecode/features/vault/vault_list_screen.dart';

class _OfflineUpdateService extends UpdateService {
  @override
  Future<UpdateCheckResult> checkForUpdate({
    String current = UpdateService.currentVersion,
  }) async =>
      UpdateCheckResult(
        currentVersion: current,
        latestVersion: current,
        hasUpdate: false,
        releaseUrl: '',
        releaseNotes: '',
      );
}

class _InMemoryGeneratorPreferencesStore extends GeneratorPreferencesStore {
  GeneratorPreferences stored = const GeneratorPreferences();

  @override
  Future<GeneratorPreferences> load({bool editor = false}) async => stored;

  @override
  void save(GeneratorPreferences preferences, {bool editor = false}) {
    stored = preferences;
  }
}

class _TestVaultSessionNotifier extends VaultSessionNotifier {
  _TestVaultSessionNotifier(List<VaultItem> items)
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

class _DetailTestRepository extends VaultRepository {
  _DetailTestRepository(this.item)
    : super(database: VaultDatabase(), crypto: DartCryptoEngine());

  final VaultItem item;

  @override
  VaultItem? getItemById(String id) => id == item.id ? item : null;
}

class _DraftTestRepository extends _DetailTestRepository {
  _DraftTestRepository(super.item);
  Map<String, dynamic>? draft;

  @override
  void preserveEditorDraft(Map<String, dynamic> value) => draft = value;

  @override
  Future<Map<String, dynamic>?> takeEditorDraft() async {
    final saved = draft;
    draft = null;
    return saved;
  }
}

class _DraftTestSession extends _TestVaultSessionNotifier {
  _DraftTestSession(super.items);

  void unlockForTest() =>
      state = state.copyWith(status: VaultAuthStatus.unlocked);
}

class _AutoBiometricNotifier extends _TestVaultSessionNotifier {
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

void main() {
  test('Card layout keeps custom labels and order across storage', () {
    const payload = VaultItemPayload(
      title: 'Example',
      username: 'tester',
      urls: ['https://example.com'],
      customFields: [
        CustomField(id: 'member', label: '会员号', value: '123'),
      ],
      fieldLayout: [
        (key: 'custom:0', label: '会员号'),
        (key: 'login', label: '账号'),
      ],
    );
    final restored = VaultItemPayload.fromJson(payload.toJson());
    expect(
      restored.displayFields.map((entry) => entry.field.label),
      ['会员号', '账号', '网址'],
    );
    expect(restored.username, 'tester');
    expect(restored.displayFields.first.field.value, '123');
    expect(
      const VaultItemPayload(title: 'Legacy', username: 'old')
          .displayFields.single.field.label,
      '账号',
    );
  });

  testWidgets('Vault list marks passkeys and category groups can collapse', (
    tester,
  ) async {
    final now = DateTime.utc(2026);
    final entry = VaultItem(
      id: 'key-item',
      vaultId: 'default',
      type: VaultItemType.websiteLogin,
      payload: VaultItemPayload(
        title: 'Test account',
        username: 'tester',
        passkeys: [
          PasskeyCredential(
            credentialId: 'fixture',
            rpId: 'example.com',
            userHandle: '',
            username: 'tester',
            privateKeyPkcs8: '',
            createdAt: now,
          ),
        ],
      ),
      createdAt: now,
      updatedAt: now,
    );
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          vaultSessionProvider.overrideWith(
            (_) => _TestVaultSessionNotifier([entry]),
          ),
        ],
        child: const MaterialApp(home: VaultListScreen()),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('通行密钥 · tester'), findsOneWidget);
    tester.state<ScaffoldState>(find.byType(Scaffold).first).openDrawer();
    await tester.pumpAndSettle();
    expect(find.text('通行密钥'), findsOneWidget);
    expect(find.text('信用卡'), findsOneWidget);
    await tester.tap(find.text('分类'));
    await tester.pumpAndSettle();
    expect(find.text('信用卡'), findsNothing);
    await tester.tap(find.text('分类'));
    await tester.pumpAndSettle();
    expect(find.text('信用卡'), findsOneWidget);

    tester.state<ScaffoldState>(find.byType(Scaffold).first).closeDrawer();
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1400, 850);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('折叠分类侧栏'));
    await tester.pumpAndSettle();
    expect(find.text('信用卡'), findsNothing);
    await tester.tap(find.byTooltip('展开分类侧栏'));
    await tester.pumpAndSettle();
    expect(find.text('信用卡'), findsOneWidget);
  });

  testWidgets('Passkey setup stays available when the key list fails', (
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
          vaultSessionProvider.overrideWith(
            (_) => _TestVaultSessionNotifier([]),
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

  testWidgets(
    'Opening the locked app starts the last selected biometric method once',
    (tester) async {
      final notifier = _AutoBiometricNotifier();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpWidget(
        ProviderScope(
          overrides: [vaultSessionProvider.overrideWith((ref) => notifier)],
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

  testWidgets(
    'Vault letter index jumps to an item and tapping Vault again returns to the top',
    (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(390, 844);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final now = DateTime.utc(2026);
      final items = [
        for (var i = 0; i < 31; i++)
          VaultItem(
            id: 'index-$i',
            vaultId: 'default',
            type: VaultItemType.websiteLogin,
            payload: VaultItemPayload(
              title: i == 30 ? 'Zebra entry' : 'Account $i',
            ),
            createdAt: now,
            updatedAt: now.subtract(Duration(seconds: i)),
          ),
      ];
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            vaultSessionProvider.overrideWith(
              (_) => _TestVaultSessionNotifier(items),
            ),
            updateCheckServiceProvider.overrideWithValue(_OfflineUpdateService()),
            autoSyncConnectivityProvider.overrideWith(
              (_) => Stream<List<ConnectivityResult>>.value(
                const [ConnectivityResult.wifi],
              ),
            ),
          ],
          child: const MaterialApp(home: HomeShell()),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Account 0').hitTestable(), findsOneWidget);
      await tester.tap(find.text('Z').hitTestable());
      await tester.pumpAndSettle();
      expect(find.text('Zebra entry').hitTestable(), findsOneWidget);
      final nav = tester.widget<NavigationBar>(find.byType(NavigationBar));
      expect(nav.selectedIndex, 0);
      await tester.tap(
        find
            .text((nav.destinations.first as NavigationDestination).label)
            .hitTestable(),
      );
      await tester.pumpAndSettle();
      expect(find.text('Account 0').hitTestable(), findsOneWidget);
    },
  );

  testWidgets('GeneratorScreen renders and switches modes cleanly', (
    WidgetTester tester,
  ) async {
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          generatorPreferencesProvider.overrideWithValue(
            _InMemoryGeneratorPreferencesStore(),
          ),
        ],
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

  testWidgets('Settings groups collapse and About shows autofill sources', (
    tester,
  ) async {
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          vaultSessionProvider.overrideWith(
            (_) => _TestVaultSessionNotifier([]),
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
  });

  testWidgets(
    'Website autofill matches the saved HTTPS host and excludes unrelated entries',
    (WidgetTester tester) async {
      final now = DateTime.now().toUtc();
      final items = [
        VaultItem(
          id: 'allowed-1',
          vaultId: 'default',
          type: VaultItemType.websiteLogin,
          payload: const VaultItemPayload(
            title: 'Allowed GitHub',
            username: 'allowed@example.com',
            urls: ['github.com/login'],
            allowAutofill: true,
          ),
          createdAt: now,
          updatedAt: now,
        ),
        VaultItem(
          id: 'blocked-1',
          vaultId: 'default',
          type: VaultItemType.websiteLogin,
          payload: const VaultItemPayload(
            title: 'Blocked GitHub',
            username: 'blocked@example.com',
            urls: ['https://github.com'],
            allowAutofill: false,
          ),
          createdAt: now,
          updatedAt: now,
        ),
        for (final (id, url) in [
          ('Different subdomain', 'https://login.github.com'),
          ('Different WWW host', 'https://www.github.com'),
          ('Different port', 'https://github.com:8443'),
          ('Insecure URL', 'http://github.com'),
          ('Other website', 'https://example.com'),
        ])
          VaultItem(
            id: id,
            vaultId: 'default',
            type: VaultItemType.websiteLogin,
            payload: VaultItemPayload(
              title: id,
              username: 'fixture-user',
              urls: [url],
              customFields: const [
                CustomField(
                  id: 'browser',
                  label: 'App',
                  value: 'com.example.browser',
                  fieldType: 'app',
                  isProtected: false,
                ),
              ],
            ),
            createdAt: now,
            updatedAt: now,
          ),
      ];

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            vaultSessionProvider.overrideWith(
              (_) => _TestVaultSessionNotifier(items),
            ),
          ],
          child: const MaterialApp(
            home: AutofillPickerScreen(
              request: AutofillRequestInfo(
                packageName: 'com.example.browser',
                webDomain: 'github.com',
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Allowed GitHub'), findsOneWidget);
      expect(find.text('Blocked GitHub'), findsNothing);
      expect(find.text('匹配此网站的账号 (1)'), findsOneWidget);
      expect(find.text('Different subdomain'), findsNothing);
      expect(find.text('Different WWW host'), findsNothing);
      expect(find.text('Different port'), findsNothing);
      expect(find.text('Insecure URL'), findsNothing);
      expect(find.text('Other website'), findsNothing);
      expect(find.text('已按单条设置隐藏 1 条关闭自动填充的密码'), findsOneWidget);
    },
  );

  testWidgets(
    'An unlocked picker can close without filling and select an account when reopened',
    (tester) async {
      const channel = MethodChannel('com.safecode.safecode/security');
      final messenger = tester.binding.defaultBinaryMessenger;
      final actions = <String>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        switch (call.method) {
          case 'cancelAutofill':
            actions.add(call.method);
            return null;
          case 'completeAutofill':
            expect((call.arguments as Map)['username'], 'fixture-user');
            actions.add(call.method);
            return true;
          default:
            return null;
        }
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

      const request = AutofillRequestInfo(
        packageName: 'com.example.browser',
        webDomain: 'example.com',
      );
      final now = DateTime.now().toUtc();
      final notifier = _TestVaultSessionNotifier([
        VaultItem(
          id: 'autofill-fixture',
          vaultId: 'default',
          type: VaultItemType.websiteLogin,
          payload: const VaultItemPayload(
            title: 'Fixture login',
            username: 'fixture-user',
            urls: ['https://example.com'],
          ),
          createdAt: now,
          updatedAt: now,
        ),
      ]);
      await tester.pumpWidget(
        ProviderScope(
          overrides: [vaultSessionProvider.overrideWith((_) => notifier)],
          child: MaterialApp(
            home: Builder(
              builder: (context) => Scaffold(
                body: TextButton(
                  onPressed: () => Navigator.of(context).push(
                    MaterialPageRoute<void>(
                      builder: (_) =>
                          const AutofillPickerScreen(request: request),
                    ),
                  ),
                  child: const Text('打开 SafeCode 填充'),
                ),
              ),
            ),
          ),
        ),
      );

      await tester.tap(find.text('打开 SafeCode 填充'));
      await tester.pumpAndSettle();
      expect(find.text('Fixture login'), findsOneWidget);
      await tester.tap(find.byTooltip('关闭'));
      await tester.pumpAndSettle();
      expect(actions, ['cancelAutofill']);
      expect(find.text('Fixture login'), findsNothing);

      await tester.tap(find.text('打开 SafeCode 填充'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Fixture login'));
      await tester.pumpAndSettle();
      expect(actions, ['cancelAutofill', 'completeAutofill']);
    },
  );

  testWidgets(
    'App autofill matches strictly by Android package name in drawer',
    (WidgetTester tester) async {
      final now = DateTime.now().toUtc();
      final items = [
        VaultItem(
          id: 'app-field-match',
          vaultId: 'default',
          type: VaultItemType.websiteLogin,
          payload: const VaultItemPayload(
            title: 'Gmail Work',
            username: 'work@gmail.com',
            customFields: [
              CustomField(
                id: 'app-1',
                label: '应用程序',
                value: 'Gmail (com.google.android.gm)',
                fieldType: 'app',
                isProtected: false,
              ),
            ],
          ),
          createdAt: now,
          updatedAt: now,
        ),
        VaultItem(
          id: 'androidapp-url-match',
          vaultId: 'default',
          type: VaultItemType.websiteLogin,
          payload: const VaultItemPayload(
            title: 'Gmail Personal',
            username: 'me@gmail.com',
            urls: ['androidapp://com.google.android.gm'],
          ),
          createdAt: now,
          updatedAt: now,
        ),
        VaultItem(
          id: 'unrelated-name-only',
          vaultId: 'default',
          type: VaultItemType.websiteLogin,
          payload: const VaultItemPayload(
            title: 'Gmail Fake By Name',
            username: 'fake@example.com',
          ),
          createdAt: now,
          updatedAt: now,
        ),
      ];

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            vaultSessionProvider.overrideWith(
              (_) => _TestVaultSessionNotifier(items),
            ),
          ],
          child: const MaterialApp(
            home: AutofillPickerScreen(
              request: AutofillRequestInfo(
                packageName: 'com.google.android.gm',
                webDomain: '',
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // 默认严格按包名匹配，不展示仅名字相似的未绑定条目
      expect(find.text('按包名匹配'), findsOneWidget);
      expect(find.text('匹配此应用的账号 (2)'), findsOneWidget);
      expect(find.text('Gmail Work'), findsOneWidget);
      expect(find.text('Gmail Personal'), findsOneWidget);
      expect(find.text('Gmail Fake By Name'), findsNothing);

      // 主动展开全部条目后才显示搜索框和其他条目
      await tester.tap(find.text('未找到？从全部条目中选择 (1)'));
      await tester.pumpAndSettle();
      await tester.drag(find.byType(ListView).first, const Offset(0, -300));
      await tester.pumpAndSettle();
      expect(find.text('Gmail Fake By Name'), findsOneWidget);
    },
  );

  testWidgets('VaultListScreen supports swipe-to-delete with undo', (
    WidgetTester tester,
  ) async {
    final now = DateTime.now().toUtc();
    final items = [
      VaultItem(
        id: 'swipe-1',
        vaultId: 'default',
        type: VaultItemType.websiteLogin,
        payload: const VaultItemPayload(
          title: 'Swipe Me',
          username: 'user@example.com',
        ),
        createdAt: now,
        updatedAt: now,
      ),
    ];

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          vaultSessionProvider.overrideWith(
            (_) => _TestVaultSessionNotifier(items),
          ),
        ],
        child: const MaterialApp(home: VaultListScreen()),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Swipe Me'), findsOneWidget);
    expect(find.text('删除'), findsNothing);

    await tester.drag(find.text('Swipe Me'), const Offset(-140, 0));
    await tester.pumpAndSettle();

    // 左滑后不直接删除，仅展开删除按钮
    expect(find.text('Swipe Me'), findsOneWidget);
    expect(find.text('删除'), findsOneWidget);

    await tester.tap(find.text('删除'));
    await tester.pumpAndSettle();

    expect(find.text('Swipe Me'), findsNothing);
    expect(find.text('已将「Swipe Me」移入回收站'), findsOneWidget);

    await tester.tap(find.text('撤销'));
    await tester.pumpAndSettle();

    expect(find.text('Swipe Me'), findsOneWidget);
  });

  testWidgets('Idle lock closes the editor and unlock restores its input', (
    tester,
  ) async {
    const channel = MethodChannel('com.safecode.safecode/security');
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (_) async => null);
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    final now = DateTime.utc(2026);
    final item = VaultItem(
      id: 'draft-card',
      vaultId: 'default',
      type: VaultItemType.websiteLogin,
      payload: const VaultItemPayload(title: 'Original card'),
      createdAt: now,
      updatedAt: now,
    );
    final repo = _DraftTestRepository(item);
    final session = _DraftTestSession([item]);
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          vaultRepositoryProvider.overrideWithValue(repo),
          vaultSessionProvider.overrideWith((_) => session),
          generatorPreferencesProvider.overrideWithValue(
            _InMemoryGeneratorPreferencesStore(),
          ),
        ],
        child: const SafeCodeApp(),
      ),
    );
    await tester.pumpAndSettle();
    final navigator = tester.state<NavigatorState>(find.byType(Navigator).first);
    navigator.push(ItemEditorScreen.route(navigator.context, existingItem: item));
    await tester.pumpAndSettle();
    final title = find.widgetWithText(TextField, 'Original card');
    await tester.showKeyboard(title);
    session.updateIdleLockMinutes(1);
    await tester.pump(const Duration(seconds: 45));
    tester.testTextInput.enterText('Unsaved editor title');
    await tester.pump(const Duration(seconds: 20));
    expect(find.byType(ItemEditorScreen), findsOneWidget);
    await tester.pump(const Duration(seconds: 41));
    await tester.pumpAndSettle();
    expect(find.byType(ItemEditorScreen), findsNothing);
    expect(repo.draft?['title'], 'Unsaved editor title');
    session.unlockForTest();
    await tester.pump();
    await tester.pump();
    await tester.pumpAndSettle();
    expect(find.byType(ItemEditorScreen), findsOneWidget);
    expect(find.widgetWithText(TextField, 'Unsaved editor title'), findsOneWidget);
    expect(repo.draft, isNull);
  });

  testWidgets('Glass card routes switch from the first frame in both directions', (
    tester,
  ) async {
    const channel = MethodChannel('com.safecode.safecode/security');
    final messenger = tester.binding.defaultBinaryMessenger;
    var appScans = 0;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'getInstalledApps') appScans++;
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

    final nav = GlobalKey<NavigatorState>();
    final now = DateTime.utc(2026);
    final item = VaultItem(
      id: 'glass-card',
      vaultId: 'default',
      type: VaultItemType.websiteLogin,
      payload: const VaultItemPayload(title: 'Glass card', username: 'tester'),
      createdAt: now,
      updatedAt: now,
    );
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          vaultRepositoryProvider.overrideWithValue(_DetailTestRepository(item)),
          vaultSessionProvider.overrideWith(
            (_) => _TestVaultSessionNotifier([item]),
          ),
        ],
        child: MaterialApp(
          navigatorKey: nav,
          theme: LiquidGlassTheme.buildTheme(
            seedColor: Colors.blue,
            brightness: Brightness.light,
            liquidGlass: true,
          ),
          builder: (context, child) => LiquidGlassBackdrop(
            enabled: true,
            seedColor: Colors.blue,
            child: child!,
          ),
          home: Builder(
            builder: (context) => Scaffold(
              body: TextButton(
                onPressed: () => Navigator.of(context).push(
                  ItemDetailScreen.route(context, item.id),
                ),
                child: const Text('Open vault item'),
              ),
            ),
          ),
        ),
      ),
    );
    final backdrop = tester.element(find.byType(LiquidGlassBackdrop));
    await tester.tap(find.text('Open vault item'));
    await tester.pump();
    expect(find.byType(ItemDetailScreen), findsOneWidget);
    expect(find.text('Open vault item'), findsNothing);
    expect(tester.element(find.byType(LiquidGlassBackdrop)), same(backdrop));

    await tester.tap(find.byTooltip('编辑'));
    await tester.pump();
    expect(find.text('编辑卡片'), findsOneWidget);
    expect(appScans, 0);
    expect(find.byType(ItemDetailScreen), findsNothing);
    expect(tester.element(find.byType(LiquidGlassBackdrop)), same(backdrop));

    nav.currentState!.pop();
    await tester.pump();
    expect(find.byType(ItemDetailScreen), findsOneWidget);
    expect(find.text('编辑卡片'), findsNothing);
    nav.currentState!.pop();
    await tester.pump();
    expect(find.text('Open vault item'), findsOneWidget);
    expect(find.byType(ItemDetailScreen), findsNothing);
    expect(tester.element(find.byType(LiquidGlassBackdrop)), same(backdrop));
  });

  testWidgets('LiquidGlassBackdrop toggles without unmounting Navigator', (
    WidgetTester tester,
  ) async {
    final enabled = ValueNotifier<bool>(false);
    addTearDown(enabled.dispose);

    await tester.pumpWidget(
      ValueListenableBuilder<bool>(
        valueListenable: enabled,
        builder: (context, isGlass, _) {
          return MaterialApp(
            builder: (context, child) => LiquidGlassBackdrop(
              enabled: isGlass,
              seedColor: Colors.blue,
              child: child ?? const SizedBox.shrink(),
            ),
            home: const Scaffold(body: Center(child: Text('Root'))),
          );
        },
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Root'), findsOneWidget);

    enabled.value = true;
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    expect(find.text('Root'), findsOneWidget);

    enabled.value = false;
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    expect(find.text('Root'), findsOneWidget);
  });

  testWidgets(
    'Fresh setup onboarding and cloud restore render cleanly on narrow mobile',
    (WidgetTester tester) async {
      tester.view.physicalSize = const Size(360, 780);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            vaultSessionProvider.overrideWith(
              (_) => _TestVaultSessionNotifier(const []),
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
            vaultSessionProvider.overrideWith(
              (_) => _TestVaultSessionNotifier(const []),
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
