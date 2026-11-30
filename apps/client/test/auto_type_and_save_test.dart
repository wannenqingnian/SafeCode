import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/autotype/auto_type_service.dart';
import 'package:safecode/core/security/android_security_service.dart';
import 'package:safecode/core/vault/vault_models.dart';

void main() {
  test('AutoTypeService matches items by foreground window title, host, and process name', () {
    final now = DateTime.now().toUtc();
    final items = [
      VaultItem(
        id: '1',
        vaultId: 'v1',
        type: VaultItemType.websiteLogin,
        payload: const VaultItemPayload(
          title: 'GitHub',
          username: 'octocat',
          password: 'Secret!1',
          urls: ['https://github.com/login'],
        ),
        createdAt: now,
        updatedAt: now,
      ),
      VaultItem(
        id: '2',
        vaultId: 'v1',
        type: VaultItemType.appLogin,
        payload: const VaultItemPayload(
          title: 'QQ Desktop',
          username: '123456789',
          password: 'Secret!2',
          urls: ['qq.exe'],
        ),
        createdAt: now,
        updatedAt: now,
      ),
      VaultItem(
        id: '3',
        vaultId: 'v1',
        type: VaultItemType.websiteLogin,
        payload: const VaultItemPayload(
          title: 'Disabled Autofill',
          username: 'hidden',
          password: 'Secret!3',
          urls: ['https://github.com'],
          allowAutofill: false,
        ),
        createdAt: now,
        updatedAt: now,
      ),
    ];

    final ghMatches = AutoTypeService.matchItems(
      items,
      windowTitle: 'Sign in to GitHub · GitHub - Google Chrome',
      processName: 'chrome.exe',
    );
    expect(ghMatches.map((e) => e.id).toList(), ['1']);

    final qqMatches = AutoTypeService.matchItems(
      items,
      windowTitle: '登录窗口',
      processName: 'QQ.exe',
    );
    expect(qqMatches.map((e) => e.id).toList(), ['2']);
  });

  test('AutoTypeService expands keystroke sequence tokens cleanly', () {
    final tokens = AutoTypeService.expandSequence(
      '{USERNAME}{TAB}{DELAY:150}{PASSWORD}{ENTER}',
      username: '{TAB}',
      password: '{ENTER}',
    );
    expect(tokens, [
      {'text': '{TAB}'},
      {'key': 'TAB'},
      {'delay': 150},
      {'text': '{ENTER}'},
      {'key': 'ENTER'},
    ]);
  });

  test('AutofillSaveRequestInfo validates required fields', () {
    const valid = AutofillSaveRequestInfo(
      packageName: 'com.tencent.mobileqq',
      webDomain: '',
      username: '123456',
      password: 'secret',
    );
    expect(valid.isValid, isTrue);

    const invalid = AutofillSaveRequestInfo(
      packageName: 'com.tencent.mobileqq',
      webDomain: '',
      username: '',
      password: '',
    );
    expect(invalid.isValid, isFalse);

    const usernameOnly = AutofillSaveRequestInfo(
      packageName: 'com.tencent.mobileqq',
      webDomain: '',
      username: '123456',
      password: '',
    );
    expect(usernameOnly.isValid, isTrue);
  });

  test('system save only updates a unique exact website and account', () {
    const request = AutofillSaveRequestInfo(
      packageName: 'com.example.browser',
      webDomain: 'example.com:8443',
      username: 'Alice',
      password: 'new value',
    );
    final now = DateTime.utc(2026);
    VaultItem entry(
      String url, {
      String username = 'Alice',
      bool allowed = true,
    }) => VaultItem(
      id: url,
      vaultId: 'default',
      type: VaultItemType.websiteLogin,
      payload: VaultItemPayload(
        title: 'Test account',
        username: username,
        urls: [url],
        allowAutofill: allowed,
      ),
      createdAt: now,
      updatedAt: now,
    );

    final exact = entry('https://example.com:8443/login');
    expect(
      request.findExisting([
        entry('https://other.example.com:8443/login'),
        entry('https://example.com/login'),
        entry('https://elsewhere.test/example.com:8443'),
        entry('https://example.com:8443/other-account', username: 'alice'),
        entry('https://example.com:8443/disabled', allowed: false),
        exact,
      ]),
      same(exact),
    );
    expect(
      request.findExisting([exact, entry('https://example.com:8443/second')]),
      isNull,
    );
  });
}
