import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/state/vault_providers.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:safecode/core/theme/liquid_glass.dart';
import 'package:safecode/features/home/home_shell.dart';
import 'package:safecode/features/sync/sync_devices_screen.dart';
import 'package:safecode/features/vault/item_detail_screen.dart';
import 'package:safecode/features/vault/vault_list_screen.dart';

import 'support/widget_fixtures.dart';

class _DetailTestRepository extends VaultRepository {
  _DetailTestRepository(this.item)
    : super(database: VaultDatabase(), crypto: DartCryptoEngine());

  final VaultItem item;

  @override
  VaultItem? getItemById(String id) => id == item.id ? item : null;
}

void main() {
  isolatedWidgetTest(
    'Vault list marks passkeys and category groups can collapse',
    (tester) async {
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
            ...offlineWidgetOverrides(),
            vaultSessionProvider.overrideWith(
              (_) => TestVaultSessionNotifier([entry]),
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
    },
  );

  isolatedWidgetTest(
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
            ...offlineWidgetOverrides(),
            vaultSessionProvider.overrideWith(
              (_) => TestVaultSessionNotifier(items),
            ),
          ],
          child: const MaterialApp(home: HomeShell()),
        ),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      expect(find.text('Account 0').hitTestable(), findsOneWidget);
      await tester.tap(find.text('Z').hitTestable());
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 600));
      expect(find.text('Zebra entry').hitTestable(), findsOneWidget);
      final nav = tester.widget<NavigationBar>(find.byType(NavigationBar));
      expect(nav.selectedIndex, 0);
      await tester.tap(
        find
            .text((nav.destinations.first as NavigationDestination).label)
            .hitTestable(),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 600));
      expect(find.text('Account 0').hitTestable(), findsOneWidget);
    },
  );

  isolatedWidgetTest('VaultListScreen supports swipe-to-delete with undo', (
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
          ...offlineWidgetOverrides(),
          vaultSessionProvider.overrideWith(
            (_) => TestVaultSessionNotifier(items),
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

  isolatedWidgetTest(
    'Glass card routes switch from the first frame in both directions',
    (tester) async {
      const channel = MethodChannel('com.cl.safecode/security');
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
        payload: const VaultItemPayload(
          title: 'Glass card',
          username: 'tester',
        ),
        createdAt: now,
        updatedAt: now,
      );
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            ...offlineWidgetOverrides(),
            vaultRepositoryProvider.overrideWithValue(
              _DetailTestRepository(item),
            ),
            vaultSessionProvider.overrideWith(
              (_) => TestVaultSessionNotifier([item]),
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
                extendBody: true,
                bottomNavigationBar: LiquidGlassNavBar(
                  selectedIndex: 0,
                  onDestinationSelected: (_) {},
                  destinations: const [
                    LiquidGlassNavDestination(
                      icon: Icons.lock_outline,
                      selectedIcon: Icons.lock,
                      label: 'Vault',
                    ),
                    LiquidGlassNavDestination(
                      icon: Icons.settings_outlined,
                      selectedIcon: Icons.settings,
                      label: 'Settings',
                    ),
                  ],
                ),
                body: Column(
                  children: [
                    TextButton(
                      onPressed: () => Navigator.of(context)
                          .push(ItemDetailScreen.route(context, item.id)),
                      child: const Text('Open vault item'),
                    ),
                    TextButton(
                      onPressed: () => Navigator.of(context)
                          .push(SyncDevicesScreen.route(context)),
                      child: const Text('Open sync'),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      );
      final backdrop = tester.element(find.byType(LiquidGlassBackdrop));
      void expectGlassScaffold() {
        final theme = Theme.of(tester.element(find.byType(Scaffold)));
        expect(theme.scaffoldBackgroundColor, Colors.transparent);
        expect(theme.cardTheme.color!.a, lessThan(1));
      }

      await tester.tap(find.text('Open vault item'));
      await tester.pump();
      expect(find.byType(ItemDetailScreen), findsOneWidget);
      expectGlassScaffold();
      expect(find.text('Open vault item'), findsNothing);
      expect(tester.element(find.byType(LiquidGlassBackdrop)), same(backdrop));

      await tester.tap(find.byTooltip('编辑'));
      await tester.pump();
      expect(find.text('编辑卡片'), findsOneWidget);
      expectGlassScaffold();
      expect(appScans, 0);
      expect(find.byType(ItemDetailScreen), findsNothing);
      expect(tester.element(find.byType(LiquidGlassBackdrop)), same(backdrop));

      nav.currentState!.pop();
      await tester.pump();
      expect(find.byType(ItemDetailScreen), findsOneWidget);
      expectGlassScaffold();
      expect(find.text('编辑卡片'), findsNothing);
      nav.currentState!.pop();
      await tester.pump();
      expect(find.text('Open vault item'), findsOneWidget);
      expect(find.byType(LiquidGlassNavBar), findsOneWidget);
      expect(
        find.descendant(
          of: find.byType(LiquidGlassNavBar),
          matching: find.byType(BackdropFilter),
        ),
        findsOneWidget,
      );
      expectGlassScaffold();
      expect(find.byType(ItemDetailScreen), findsNothing);
      expect(tester.element(find.byType(LiquidGlassBackdrop)), same(backdrop));

      await tester.tap(find.text('Open sync'));
      await tester.pump();
      expect(find.byType(SyncDevicesScreen), findsOneWidget);
      expect(find.text('Open sync'), findsNothing);
      expectGlassScaffold();
      nav.currentState!.pop();
      await tester.pump();
      expect(find.byType(SyncDevicesScreen), findsNothing);
      expect(find.byType(LiquidGlassNavBar), findsOneWidget);
      expectGlassScaffold();
      expect(tester.element(find.byType(LiquidGlassBackdrop)), same(backdrop));
    },
  );

  isolatedWidgetTest(
    'LiquidGlassBackdrop toggles without unmounting Navigator',
    (WidgetTester tester) async {
      final enabled = ValueNotifier<bool>(false);
      addTearDown(enabled.dispose);

      await tester.pumpWidget(
        ValueListenableBuilder<bool>(
          valueListenable: enabled,
          builder: (context, isGlass, _) {
            return MaterialApp(
              theme: LiquidGlassTheme.buildTheme(
                seedColor: Colors.blue,
                brightness: Brightness.light,
                liquidGlass: isGlass,
              ),
              builder: (context, child) => LiquidGlassBackdrop(
                enabled: isGlass,
                seedColor: Colors.blue,
                fallbackColor: LiquidGlassTheme.standardCanvas(Brightness.light),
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
      await tester.pump();
      final backdrop = tester.widget<Stack>(
        find.descendant(
          of: find.byType(LiquidGlassBackdrop),
          matching: find.byType(Stack),
        ).first,
      );
      final background = (backdrop.children.first as Positioned).child as ColoredBox;
      expect(background.color, LiquidGlassTheme.standardCanvas(Brightness.light));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(find.text('Root'), findsOneWidget);
    },
  );
}
