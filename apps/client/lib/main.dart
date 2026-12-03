import 'dart:async';
import 'dart:io' show Platform;
import 'dart:ui' show AppExitResponse;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/material.dart';

import 'core/l10n/app_strings.dart';

import 'package:flutter/services.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

import 'core/bridge/browser_bridge_provider.dart';
import 'core/security/android_security_service.dart';
import 'core/state/vault_providers.dart';
import 'core/security/session_quick_unlock.dart';
import 'core/theme/liquid_glass.dart';
import 'core/vault/card_templates.dart';
import 'features/auth/setup_unlock_screen.dart';
import 'features/autofill/autofill_picker_screen.dart';
import 'features/home/home_shell.dart';
import 'features/vault/item_editor_screen.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  if (!kIsWeb && (Platform.isWindows || Platform.isLinux || Platform.isMacOS)) {
    sqfliteFfiInit();
    databaseFactory = databaseFactoryFfi;
  }
  runApp(const ProviderScope(child: SafeCodeApp()));
}

class SafeCodeApp extends ConsumerStatefulWidget {
  const SafeCodeApp({super.key});

  @override
  ConsumerState<SafeCodeApp> createState() => _SafeCodeAppState();
}

class _SafeCodeAppState extends ConsumerState<SafeCodeApp> {
  final GlobalKey<NavigatorState> _navigatorKey = GlobalKey<NavigatorState>();
  AppLifecycleListener? _autoSyncLifecycle;
  AppLifecycleListener? _windowsLifecycle;
  BrowserBridgeNotifier? _browserBridge;

  @override
  void initState() {
    super.initState();
    _initializeAutoSync();
    if (BrowserBridgeNotifier.isDesktopPlatform) {
      final bridge = ref.read(browserBridgeProvider.notifier);
      bridge.passkeyAuthorizer = _authorizeBrowserPasskey;
      _browserBridge = bridge;
    }
    if (!VaultSessionNotifier.isWindows) return;
    WindowsSecurity.channel.setMethodCallHandler((call) async {
      if (call.method == 'sessionChanged' && mounted) {
        ref
            .read(vaultSessionProvider.notifier)
            .onWindowsSessionChanged(call.arguments == true);
      }
    });
    _windowsLifecycle = AppLifecycleListener(
      onInactive: _onWindowsBackground,
      onHide: _onWindowsBackground,
      onResume: () =>
          ref.read(vaultSessionProvider.notifier).onWindowsWindowActivated(),
      onExitRequested: () async {
        ref.read(vaultSessionProvider.notifier).onWindowsWindowClosing();
        return AppExitResponse.exit;
      },
    );
    HardwareKeyboard.instance.addHandler(_onWindowsKey);
  }

  Future<void> _initializeAutoSync() async {
    if (!kIsWeb &&
        Platform.isAndroid &&
        await ref.read(androidSecurityProvider).isAutofillHost()) {
      return;
    }
    if (!mounted) return;
    final sync = ref.read(autoSyncProvider.notifier);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    sync.setForeground(
      lifecycle == null || lifecycle == AppLifecycleState.resumed,
    );
    _autoSyncLifecycle = AppLifecycleListener(
      onStateChange: (state) =>
          sync.setForeground(state == AppLifecycleState.resumed),
    );
  }

  void _onWindowsBackground() {
    if (ref.read(appThemeProvider).lockOnExit &&
        ref.read(vaultSessionProvider).status == VaultAuthStatus.unlocked) {
      ref.read(vaultSessionProvider.notifier).lock();
    }
  }

  bool _onWindowsKey(KeyEvent event) {
    if (event is KeyDownEvent || event is KeyRepeatEvent) _recordActivity();
    return false;
  }

  void _recordActivity() =>
      ref.read(vaultSessionProvider.notifier).recordUserActivity();

  Future<bool> _authorizeBrowserPasskey(
    String origin,
    String rpId,
    String username,
    bool creating,
    Duration remaining,
  ) async {
    final navigator = _navigatorKey.currentState;
    final dialogContext = _navigatorKey.currentContext;
    if (!mounted || navigator == null || dialogContext == null) return false;
    final repository = ref.read(vaultRepositoryProvider);
    final sessionIsCurrent = repository.captureUnlockedSession();
    if (!sessionIsCurrent()) return false;
    var password = '';
    var checking = false;
    var incorrect = false;
    final english = ref.read(appThemeProvider).locale.languageCode == 'en';
    late final DialogRoute<bool> route;
    route = DialogRoute<bool>(
      context: dialogContext,
      barrierDismissible: false,
      builder: (context) => StatefulBuilder(
        builder: (context, setState) {
          Future<void> confirm() async {
            if (checking || password.isEmpty || !sessionIsCurrent()) return;
            setState(() {
              checking = true;
              incorrect = false;
            });
            try {
              await repository.verifyMasterPassword(password);
              if (context.mounted && route.isCurrent) {
                navigator.pop(sessionIsCurrent());
              }
            } catch (_) {
              if (context.mounted) {
                setState(() {
                  checking = false;
                  incorrect = true;
                });
              }
            }
          }

          return AlertDialog(
            title: Text(
              creating
                  ? (english
                        ? 'Create a browser passkey'
                        : ui(context, "创建浏览器通行密钥"))
                  : (english
                        ? 'Sign in with a browser passkey'
                        : ui(context, "使用浏览器通行密钥登录")),
            ),
            content: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('$origin\nRP ID  $rpId\n$username'),
                  const SizedBox(height: 16),
                  TextField(
                    autofocus: true,
                    obscureText: true,
                    readOnly: checking,
                    enableSuggestions: false,
                    autocorrect: false,
                    onChanged: (value) => password = value,
                    onSubmitted: (_) => unawaited(confirm()),
                    decoration: InputDecoration(
                      labelText: english
                          ? 'Master password'
                          : ui(context, "主密码"),
                      errorText: incorrect
                          ? (english
                                ? 'Verification failed'
                                : ui(context, "验证失败"))
                          : null,
                    ),
                  ),
                ],
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => navigator.pop(false),
                child: Text(
                  MaterialLocalizations.of(context).cancelButtonLabel,
                ),
              ),
              FilledButton(
                onPressed: checking ? null : confirm,
                child: Text(english ? 'Verify' : ui(context, "验证")),
              ),
            ],
          );
        },
      ),
    );
    final result = navigator.push(route);
    final timeout = Timer(remaining, () {
      if (navigator.mounted && route.isActive) {
        navigator.removeRoute(route, false);
      }
    });
    try {
      return await result == true && sessionIsCurrent();
    } finally {
      timeout.cancel();
      password = '';
    }
  }

  @override
  void dispose() {
    _browserBridge?.passkeyAuthorizer = null;
    _autoSyncLifecycle?.dispose();
    if (_windowsLifecycle != null) {
      HardwareKeyboard.instance.removeHandler(_onWindowsKey);
      WindowsSecurity.channel.setMethodCallHandler(null);
      _windowsLifecycle!.dispose();
    }
    super.dispose();
  }

  Future<void> _restoreEditorAfterUnlock() async {
    if (!mounted) return;
    try {
      if (await ref.read(_pendingAutofillProvider.future) != null) return;
    } on PlatformException {
      // The normal app can still restore a draft if the autofill probe fails.
    }
    if (!mounted ||
        ref.read(vaultSessionProvider).status != VaultAuthStatus.unlocked) {
      return;
    }
    final repo = ref.read(vaultRepositoryProvider);
    final draft = await repo.takeEditorDraft();
    if (!mounted ||
        draft == null ||
        ref.read(vaultSessionProvider).status != VaultAuthStatus.unlocked) {
      return;
    }
    final id = draft['itemId'] as String?;
    final existing = id == null ? null : repo.getItemById(id);
    if (id != null && (existing == null || existing.isDeleted)) return;
    final navigator = _navigatorKey.currentState;
    if (navigator == null) return;
    final template = CardTemplate.builtins
        .where((entry) => entry.id == draft['templateId'])
        .firstOrNull;
    navigator.push(
      ItemEditorScreen.route(
        navigator.context,
        existingItem: existing,
        template: template,
        draft: draft,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final (mode, locale, seedColor, liquidGlass) = ref.watch(
      appThemeProvider.select(
        (state) =>
            (state.mode, state.locale, state.seedColor, state.liquidGlass),
      ),
    );

    ref.listen<VaultSessionState>(vaultSessionProvider, (prev, next) {
      if (prev?.status == next.status) return;
      final status = next.status;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted || ref.read(vaultSessionProvider).status != status) return;
        if (status == VaultAuthStatus.unlocked) {
          unawaited(_restoreEditorAfterUnlock());
        } else {
          _navigatorKey.currentState?.popUntil((route) => route.isFirst);
        }
      });
    });

    return MaterialApp(
      navigatorKey: _navigatorKey,
      title: 'SafeCode',
      debugShowCheckedModeBanner: false,
      themeMode: mode,
      locale: locale,
      localizationsDelegates: const [
        AppStrings.delegate,
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      supportedLocales: AppStrings.supportedLocales,
      theme: LiquidGlassTheme.buildTheme(
        seedColor: seedColor,
        brightness: Brightness.light,
        liquidGlass: liquidGlass,
      ),
      darkTheme: LiquidGlassTheme.buildTheme(
        seedColor: seedColor,
        brightness: Brightness.dark,
        liquidGlass: liquidGlass,
      ),
      builder: (context, child) {
        final autofillReq = ref.watch(_pendingAutofillProvider).valueOrNull;
        return Listener(
          behavior: HitTestBehavior.translucent,
          onPointerDown: (_) => _recordActivity(),
          onPointerSignal: (_) => _recordActivity(),
          child: LiquidGlassBackdrop(
            enabled: liquidGlass && autofillReq == null,
            seedColor: seedColor,
            // Cover the window while the Scaffold animates to its solid color.
            fallbackColor: autofillReq == null
                ? LiquidGlassTheme.standardCanvas(Theme.of(context).brightness)
                : null,
            child: child ?? const SizedBox.shrink(),
          ),
        );
      },
      home: const _RootGate(),
    );
  }
}

final _pendingAutofillProvider = FutureProvider<AutofillRequestInfo?>((
  ref,
) async {
  return ref.read(androidSecurityProvider).getPendingAutofillRequest();
});

class _RootGate extends ConsumerWidget {
  const _RootGate();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final status = ref.watch(vaultSessionProvider.select((s) => s.status));
    final autofillReq = ref.watch(_pendingAutofillProvider).valueOrNull;

    if (autofillReq != null) {
      if (status == VaultAuthStatus.unlocked) {
        return AutofillPickerScreen(
          key: const ValueKey('autofill_drawer'),
          request: autofillReq,
        );
      }
      if (status == VaultAuthStatus.locked) {
        return _AutofillUnlockDrawer(
          onDismiss: () => ref.read(androidSecurityProvider).cancelAutofill(),
        );
      }
    }

    return switch (status) {
      VaultAuthStatus.loading => const Scaffold(
        key: ValueKey('loading'),
        body: Center(child: CircularProgressIndicator()),
      ),
      VaultAuthStatus.uninitialized => const SetupUnlockScreen(
        key: ValueKey('setup'),
        isSetupMode: true,
      ),
      VaultAuthStatus.locked => const SetupUnlockScreen(
        key: ValueKey('unlock'),
        isSetupMode: false,
      ),
      VaultAuthStatus.unlocked => const HomeShell(key: ValueKey('home')),
    };
  }
}

class _AutofillUnlockDrawer extends StatelessWidget {
  const _AutofillUnlockDrawer({required this.onDismiss});

  final VoidCallback onDismiss;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final height = MediaQuery.sizeOf(context).height;
    return PopScope(
      canPop: false,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) onDismiss();
      },
      child: Scaffold(
        backgroundColor: Colors.transparent,
        body: Stack(
          children: [
            Positioned.fill(
              child: GestureDetector(
                behavior: HitTestBehavior.opaque,
                onTap: onDismiss,
                child: ColoredBox(color: Colors.black.withValues(alpha: 0.28)),
              ),
            ),
            Align(
              alignment: Alignment.bottomCenter,
              child: Material(
                color: theme.colorScheme.surface,
                elevation: 16,
                borderRadius: const BorderRadius.vertical(
                  top: Radius.circular(24),
                ),
                clipBehavior: Clip.antiAlias,
                child: SizedBox(
                  height: height * 0.76,
                  width: double.infinity,
                  child: Column(
                    children: [
                      Padding(
                        padding: const EdgeInsets.only(top: 10, bottom: 2),
                        child: Container(
                          width: 38,
                          height: 4,
                          decoration: BoxDecoration(
                            color: theme.colorScheme.outlineVariant,
                            borderRadius: BorderRadius.circular(2),
                          ),
                        ),
                      ),
                      const Expanded(
                        child: SetupUnlockScreen(
                          key: ValueKey('autofill_unlock'),
                          isSetupMode: false,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
