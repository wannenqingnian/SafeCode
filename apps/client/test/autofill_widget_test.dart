import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/security/android_security_service.dart';
import 'package:safecode/core/state/vault_providers.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/features/autofill/autofill_picker_screen.dart';

import 'support/widget_fixtures.dart';

void main() {
  isolatedWidgetTest(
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
            ...offlineWidgetOverrides(),
            vaultSessionProvider.overrideWith(
              (_) => TestVaultSessionNotifier(items),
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

  isolatedWidgetTest(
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
      final notifier = TestVaultSessionNotifier([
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
          overrides: [
            ...offlineWidgetOverrides(),
            vaultSessionProvider.overrideWith((_) => notifier),
          ],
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

  isolatedWidgetTest(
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
            ...offlineWidgetOverrides(),
            vaultSessionProvider.overrideWith(
              (_) => TestVaultSessionNotifier(items),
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
}
