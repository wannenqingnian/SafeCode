import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/state/vault_providers.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:safecode/features/vault/item_editor_screen.dart';
import 'package:safecode/main.dart';

import 'support/widget_fixtures.dart';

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

class _DraftTestSession extends TestVaultSessionNotifier {
  _DraftTestSession(super.items);

  void unlockForTest() =>
      state = state.copyWith(status: VaultAuthStatus.unlocked);
}

void main() {
  isolatedWidgetTest(
    'Idle lock closes the editor and unlock restores its input',
    (tester) async {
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
            ...offlineWidgetOverrides(),
            vaultRepositoryProvider.overrideWithValue(repo),
            vaultSessionProvider.overrideWith((_) => session),
          ],
          child: const SafeCodeApp(),
        ),
      );
      await tester.pumpAndSettle();
      final navigator = tester.state<NavigatorState>(
        find.byType(Navigator).first,
      );
      navigator.push(
        ItemEditorScreen.route(navigator.context, existingItem: item),
      );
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
      expect(
        find.widgetWithText(TextField, 'Unsaved editor title'),
        findsOneWidget,
      );
      expect(repo.draft, isNull);
    },
  );
}
