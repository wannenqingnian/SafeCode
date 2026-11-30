import 'dart:io' show Platform;
import 'dart:ui' show AppExitResponse;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

import 'core/security/android_security_service.dart';
import 'core/state/vault_providers.dart';
import 'core/security/session_quick_unlock.dart';
import 'core/theme/liquid_glass.dart';
import 'features/auth/setup_unlock_screen.dart';
import 'features/autofill/autofill_picker_screen.dart';
import 'features/home/home_shell.dart';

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

  @override
  void initState() {
    super.initState();
    _initializeAutoSync();
    if (!VaultSessionNotifier.isWindows) return;
    WindowsSecurity.channel.setMethodCallHandler((call) async {
      if (call.method == 'sessionChanged' && mounted) {
        ref.read(vaultSessionProvider.notifier)
            .onWindowsSessionChanged(call.arguments == true);
      }
    });
    _windowsLifecycle = AppLifecycleListener(
      onInactive: _onWindowsBackground,
      onHide: _onWindowsBackground,
      onResume: () => ref.read(vaultSessionProvider.notifier).onWindowsWindowActivated(),
      onExitRequested: () async {
        ref.read(vaultSessionProvider.notifier).onWindowsWindowClosing();
        return AppExitResponse.exit;
      },
    );
    HardwareKeyboard.instance.addHandler(_onWindowsKey);
  }

  Future<void> _initializeAutoSync() async {
    if (!kIsWeb && Platform.isAndroid &&
        await ref.read(androidSecurityProvider).isAutofillHost()) {
      return;
    }
    if (!mounted) return;
    final sync = ref.read(autoSyncProvider.notifier);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    sync.setForeground(lifecycle == null || lifecycle == AppLifecycleState.resumed);
    _autoSyncLifecycle = AppLifecycleListener(
      onStateChange: (state) => sync.setForeground(state == AppLifecycleState.resumed),
    );
  }

  void _onWindowsBackground() {
    if (ref.read(appThemeProvider).lockOnExit &&
        ref.read(vaultSessionProvider).status == VaultAuthStatus.unlocked) {
      ref.read(vaultSessionProvider.notifier).lock();
    }
  }

  bool _onWindowsKey(KeyEvent event) {
    if (event is KeyDownEvent || event is KeyRepeatEvent) _onWindowsActivity();
    return false;
  }

  void _onWindowsActivity() =>
      ref.read(vaultSessionProvider.notifier).recordUserActivity();

  @override
  void dispose() {
    _autoSyncLifecycle?.dispose();
    if (_windowsLifecycle != null) {
      HardwareKeyboard.instance.removeHandler(_onWindowsKey);
      WindowsSecurity.channel.setMethodCallHandler(null);
      _windowsLifecycle!.dispose();
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final themeState = ref.watch(appThemeProvider);

    ref.listen<VaultSessionState>(vaultSessionProvider, (prev, next) {
      if (prev?.status != next.status &&
          next.status != VaultAuthStatus.unlocked) {
        WidgetsBinding.instance.addPostFrameCallback((_) {
          _navigatorKey.currentState?.popUntil((route) => route.isFirst);
        });
      }
    });

    return MaterialApp(
      navigatorKey: _navigatorKey,
      title: 'SafeCode',
      debugShowCheckedModeBanner: false,
      themeMode: themeState.mode,
      locale: themeState.locale,
      localizationsDelegates: const [
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      supportedLocales: const [
        Locale('zh', 'CN'),
        Locale('zh', 'TW'),
        Locale('en', 'US'),
      ],
      theme: LiquidGlassTheme.buildTheme(
        seedColor: themeState.seedColor,
        brightness: Brightness.light,
        liquidGlass: themeState.liquidGlass,
      ),
      darkTheme: LiquidGlassTheme.buildTheme(
        seedColor: themeState.seedColor,
        brightness: Brightness.dark,
        liquidGlass: themeState.liquidGlass,
      ),
      builder: (context, child) {
        final autofillReq = ref.watch(_pendingAutofillProvider).valueOrNull;
        final isAutofillDrawer = autofillReq != null;
        final content = isAutofillDrawer
            ? (child ?? const SizedBox.shrink())
            : LiquidGlassBackdrop(
                enabled: themeState.liquidGlass,
                seedColor: themeState.seedColor,
                child: child ?? const SizedBox.shrink(),
              );
        return VaultSessionNotifier.isWindows
            ? Listener(
                behavior: HitTestBehavior.translucent,
                onPointerDown: (_) => _onWindowsActivity(),
                onPointerSignal: (_) => _onWindowsActivity(),
                child: content,
              )
            : content;
      },
      home: const _RootGate(),
    );
  }
}

final _pendingAutofillProvider =
    FutureProvider<AutofillRequestInfo?>((ref) async {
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
      VaultAuthStatus.unlocked => const HomeShell(
          key: ValueKey('home'),
        ),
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
                child: ColoredBox(
                  color: Colors.black.withValues(alpha: 0.28),
                ),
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
