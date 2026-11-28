import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/l10n/app_strings.dart';
import '../../core/state/vault_providers.dart';
import '../../core/theme/liquid_glass.dart';
import '../autofill/autofill_picker_screen.dart';
import '../generator/generator_screen.dart';
import '../import_export/import_export_screen.dart';
import '../security/security_center_screen.dart';
import '../settings/settings_screen.dart';
import '../sic_import/sic_import_wizard_screen.dart';
import '../vault/vault_list_screen.dart';

class HomeShell extends ConsumerStatefulWidget {
  const HomeShell({super.key});

  @override
  ConsumerState<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends ConsumerState<HomeShell>
    with WidgetsBindingObserver {
  int _selectedIndex = 0;

  bool _autofillDialogOpen = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _syncPolicyAndAutoBackup();
      _maybeShowRecoveryKeyDialog();
      _checkPendingAutofill();
    });
  }

  Future<void> _syncPolicyAndAutoBackup() async {
    if (!mounted) return;
    final themeState = ref.read(appThemeProvider);
    final notifier = ref.read(vaultSessionProvider.notifier);
    notifier.lockOnExit = themeState.lockOnExit;
    notifier.maxFailedAttemptsBeforeWipe =
        themeState.maxFailedAttemptsBeforeWipe;
    notifier.updateIdleLockMinutes(themeState.idleLockMinutes);

    final freq = themeState.autoBackupFrequency;
    if (freq == AutoBackupFrequency.never) return;
    final last = themeState.lastAutoBackupAt;
    final now = DateTime.now().toUtc();
    final interval = freq == AutoBackupFrequency.daily
        ? const Duration(hours: 24)
        : const Duration(days: 7);
    if (last == null || now.difference(last) >= interval) {
      try {
        await ref.read(vaultRepositoryProvider).createAutoEncryptedBackup();
        ref.read(appThemeProvider.notifier).recordAutoBackupCompleted(now);
      } catch (_) {}
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    final notifier = ref.read(vaultSessionProvider.notifier);
    if (state == AppLifecycleState.paused) {
      notifier.onAppPaused();
    } else if (state == AppLifecycleState.resumed) {
      notifier.onAppResumed();
      _checkPendingAutofill();
    }
  }

  Future<void> _checkPendingAutofill() async {
    if (_autofillDialogOpen || !mounted) return;
    final req =
        await ref.read(androidSecurityProvider).getPendingAutofillRequest();
    if (req == null || !mounted) return;
    _autofillDialogOpen = true;
    await Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => AutofillPickerScreen(request: req),
      ),
    );
    _autofillDialogOpen = false;
  }

  void _maybeShowRecoveryKeyDialog() {
    final code = ref.read(vaultSessionProvider).pendingRecoveryCode;
    if (code == null || !mounted) return;
    showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: const Text('请妥善保存 256-bit 恢复码'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'SafeCode 采用零知识架构，无法替您找回主密码。请将以下恢复码离线抄写并安全保管：',
            ),
            const SizedBox(height: 12),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: Theme.of(ctx).colorScheme.surfaceContainerHighest,
                borderRadius: BorderRadius.circular(12),
              ),
              child: SelectableText(
                code,
                style: const TextStyle(
                  fontFamily: 'monospace',
                  fontSize: 13,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () async {
              await ref.read(androidSecurityProvider).copySensitive(code);
              if (ctx.mounted) {
                ScaffoldMessenger.of(ctx).showSnackBar(
                  const SnackBar(content: Text('恢复码已复制（30 秒后自动清除剪贴板）')),
                );
              }
            },
            child: const Text('复制'),
          ),
          FilledButton(
            onPressed: () {
              final notifier = ref.read(vaultSessionProvider.notifier);
              final postAction =
                  ref.read(vaultSessionProvider).pendingPostSetupAction;
              notifier.acknowledgeRecoveryCode();
              notifier.clearPostSetupAction();
              Navigator.of(ctx).pop();
              if (postAction == 'sic_import' && mounted) {
                Navigator.of(context).push(
                  MaterialPageRoute<void>(
                    builder: (_) => const SicImportWizardScreen(),
                  ),
                );
              } else if (postAction == 'general_import' && mounted) {
                Navigator.of(context).push(
                  MaterialPageRoute<void>(
                    builder: (_) => const ImportExportScreen(),
                  ),
                );
              }
            },
            child: const Text('我已妥善保存'),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final themeState = ref.watch(appThemeProvider);
    final s = AppStrings(themeState.locale);

    const pages = [
      VaultListScreen(),
      GeneratorScreen(),
      SecurityCenterScreen(),
      SettingsScreen(),
    ];

    final navBar = TooltipVisibility(
      visible: false,
      child: NavigationBar(
        selectedIndex: _selectedIndex,
        onDestinationSelected: (idx) => setState(() => _selectedIndex = idx),
        destinations: [
          NavigationDestination(
            icon: const Icon(Icons.lock_outline_rounded),
            selectedIcon: const Icon(Icons.lock_rounded),
            label: s.navVault,
            tooltip: '',
          ),
          NavigationDestination(
            icon: const Icon(Icons.password_outlined),
            selectedIcon: const Icon(Icons.password_rounded),
            label: s.navGenerator,
            tooltip: '',
          ),
          NavigationDestination(
            icon: const Icon(Icons.shield_outlined),
            selectedIcon: const Icon(Icons.shield_rounded),
            label: s.navSecurity,
            tooltip: '',
          ),
          NavigationDestination(
            icon: const Icon(Icons.settings_outlined),
            selectedIcon: const Icon(Icons.settings_rounded),
            label: s.navSettings,
            tooltip: '',
          ),
        ],
      ),
    );

    return Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: (_) =>
          ref.read(vaultSessionProvider.notifier).recordUserActivity(),
      child: LayoutBuilder(
        builder: (context, constraints) {
          final isDesktopOrTablet = constraints.maxWidth >= 760;
          final isWideDesktop = constraints.maxWidth >= 1080;

          if (isDesktopOrTablet) {
            return Scaffold(
              body: Row(
                children: [
                  SafeArea(
                    child: NavigationRail(
                      extended: isWideDesktop,
                      selectedIndex: _selectedIndex,
                      onDestinationSelected: (idx) =>
                          setState(() => _selectedIndex = idx),
                      leading: Padding(
                        padding: const EdgeInsets.symmetric(vertical: 12),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            CircleAvatar(
                              radius: 18,
                              backgroundColor: Theme.of(context)
                                  .colorScheme
                                  .primaryContainer,
                              child: Icon(
                                Icons.shield_rounded,
                                size: 20,
                                color: Theme.of(context).colorScheme.primary,
                              ),
                            ),
                            if (isWideDesktop) ...[
                              const SizedBox(width: 10),
                              const Text(
                                'SafeCode',
                                style: TextStyle(
                                  fontWeight: FontWeight.bold,
                                  fontSize: 16,
                                ),
                              ),
                            ],
                          ],
                        ),
                      ),
                      destinations: [
                        NavigationRailDestination(
                          icon: const Icon(Icons.lock_outline_rounded),
                          selectedIcon: const Icon(Icons.lock_rounded),
                          label: Text(s.navVault),
                        ),
                        NavigationRailDestination(
                          icon: const Icon(Icons.password_outlined),
                          selectedIcon: const Icon(Icons.password_rounded),
                          label: Text(s.navGenerator),
                        ),
                        NavigationRailDestination(
                          icon: const Icon(Icons.shield_outlined),
                          selectedIcon: const Icon(Icons.shield_rounded),
                          label: Text(s.navSecurity),
                        ),
                        NavigationRailDestination(
                          icon: const Icon(Icons.settings_outlined),
                          selectedIcon: const Icon(Icons.settings_rounded),
                          label: Text(s.navSettings),
                        ),
                      ],
                    ),
                  ),
                  const VerticalDivider(width: 1, thickness: 0.6),
                  Expanded(
                    child: IndexedStack(index: _selectedIndex, children: pages),
                  ),
                ],
              ),
            );
          }

          return Scaffold(
            extendBody: themeState.liquidGlass,
            body: IndexedStack(index: _selectedIndex, children: pages),
            bottomNavigationBar: themeState.liquidGlass
                ? LiquidGlassDock(child: navBar)
                : navBar,
          );
        },
      ),
    );
  }
}
