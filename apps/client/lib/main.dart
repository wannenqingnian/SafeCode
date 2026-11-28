import 'dart:io' show Platform;
import 'dart:ui' show AppExitResponse;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

import 'core/state/vault_providers.dart';
import 'core/security/session_quick_unlock.dart';
import 'core/theme/liquid_glass.dart';
import 'features/auth/setup_unlock_screen.dart';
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
  AppLifecycleListener? _windowsLifecycle;

  @override
  void initState() {
    super.initState();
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
        final backdrop = LiquidGlassBackdrop(
          enabled: themeState.liquidGlass,
          seedColor: themeState.seedColor,
          child: child ?? const SizedBox.shrink(),
        );
        return VaultSessionNotifier.isWindows
            ? Listener(
                behavior: HitTestBehavior.translucent,
                onPointerDown: (_) => _onWindowsActivity(),
                onPointerSignal: (_) => _onWindowsActivity(),
                child: backdrop,
              )
            : backdrop;
      },
      home: const _RootGate(),
    );
  }
}

class _RootGate extends ConsumerWidget {
  const _RootGate();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final status = ref.watch(vaultSessionProvider.select((s) => s.status));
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
