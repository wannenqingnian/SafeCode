import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/security/android_security_service.dart';
import 'package:safecode/core/state/vault_providers.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:safecode/core/theme/liquid_glass.dart';
import 'package:safecode/features/autofill/autofill_picker_screen.dart';
import 'package:safecode/features/generator/generator_screen.dart';
import 'package:safecode/features/vault/vault_list_screen.dart';

class _TestVaultSessionNotifier extends VaultSessionNotifier {
  _TestVaultSessionNotifier(List<VaultItem> items)
      : super(
          VaultRepository(
            database: VaultDatabase(),
            crypto: DartCryptoEngine(),
          ),
          AndroidSecurityService(),
        ) {
    state = VaultSessionState(
      status: VaultAuthStatus.unlocked,
      items: items,
    );
  }

  @override
  Future<void> checkStatus() async {}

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

void main() {
  testWidgets('GeneratorScreen renders and switches modes cleanly',
      (WidgetTester tester) async {
    await tester.pumpWidget(
      const ProviderScope(
        child: MaterialApp(home: GeneratorScreen()),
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

  testWidgets('AutofillPickerScreen excludes items with allowAutofill disabled',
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
          urls: ['https://github.com'],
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
              packageName: '',
              webDomain: 'github.com',
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Allowed GitHub'), findsOneWidget);
    expect(find.text('Blocked GitHub'), findsNothing);
    expect(find.text('匹配此应用的账号 (1)'), findsOneWidget);
    expect(find.text('已按单条设置隐藏 1 条关闭自动填充的密码'), findsOneWidget);
  });

  testWidgets('VaultListScreen supports swipe-to-delete with undo',
      (WidgetTester tester) async {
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

    await tester.drag(find.text('Swipe Me'), const Offset(-500, 0));
    await tester.pumpAndSettle();

    expect(find.text('Swipe Me'), findsNothing);
    expect(find.text('已将「Swipe Me」移入回收站'), findsOneWidget);

    await tester.tap(find.text('撤销'));
    await tester.pumpAndSettle();

    expect(find.text('Swipe Me'), findsOneWidget);
  });

  testWidgets('LiquidGlassBackdrop toggles without unmounting Navigator',
      (WidgetTester tester) async {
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
}
