import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/autotype/auto_type_service.dart';
import '../../core/l10n/app_strings.dart';
import '../../core/state/vault_providers.dart';
import '../../core/theme/liquid_glass.dart';
import '../../core/update/update_service.dart';
import '../../core/vault/vault_models.dart';
import '../autofill/autofill_picker_screen.dart';
import '../generator/generator_screen.dart';
import '../import_export/import_export_screen.dart';
import '../security/security_center_screen.dart';
import '../settings/settings_screen.dart';
import '../sync/sync_devices_screen.dart';
import '../vault/vault_list_screen.dart';

final _startupUpdateChecked = StateProvider<bool>((ref) => false);

class HomeShell extends ConsumerStatefulWidget {
  const HomeShell({super.key});

  @override
  ConsumerState<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends ConsumerState<HomeShell>
    with WidgetsBindingObserver {
  int _selectedIndex = 0;
  final _vaultTopRequest = ValueNotifier(0);
  late final _vaultPage = VaultListScreen(topRequest: _vaultTopRequest);

  bool _autofillDialogOpen = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _syncPolicyAndAutoBackup();
      _maybeShowRecoveryKeyDialog();
      _maybeRemindAboutPassword();
      _checkPendingAutofill();
      _checkStartupUpdate();
    });
    if (VaultSessionNotifier.isWindows) {
      AutoTypeService.channel.setMethodCallHandler((call) async {
        if (call.method == 'onHotkeyTriggered' && mounted) {
          final args = (call.arguments as Map?) ?? const {};
          final requestId = args['requestId'];
          if (requestId is! int) return;
          _showAutoTypePicker(
            requestId: requestId,
            windowTitle: (args['windowTitle'] as String? ?? '').trim(),
            processName: (args['processName'] as String? ?? '').trim(),
          );
        }
      });
    }
  }

  Future<void> _checkStartupUpdate() async {
    await ref.read(appThemeProvider.notifier).settingsLoaded;
    if (!mounted ||
        !ref.read(appThemeProvider).autoCheckUpdates ||
        ref.read(_startupUpdateChecked)) {
      return;
    }
    ref.read(_startupUpdateChecked.notifier).state = true;
    UpdateCheckResult result;
    try {
      result = await ref.read(updateCheckServiceProvider).checkForUpdate();
    } catch (_) {
      return;
    }
    if (!mounted ||
        !result.hasUpdate ||
        !ref.read(appThemeProvider).autoCheckUpdates ||
        ref.read(appThemeProvider).dismissedUpdateVersion ==
            result.latestVersion) {
      return;
    }
    await const SettingsScreen().showUpdateResult(context, ref, result);
  }

  Future<void> _maybeRemindAboutPassword() async {
    try {
      final due = await ref
          .read(vaultSessionProvider.notifier)
          .takePasswordReminder();
      if (mounted && due) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(ui(context, "请记住保险库的完整主密码，并将恢复码保存在安全的地方。"))),
        );
      }
    } catch (_) {
      // Reminder failures should not affect vault access.
    }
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
    _vaultTopRequest.dispose();
    if (VaultSessionNotifier.isWindows) {
      AutoTypeService.channel.setMethodCallHandler(null);
    }
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  void _selectDestination(int index) {
    if (index == 0 && _selectedIndex == 0) {
      _vaultTopRequest.value++;
    } else if (_selectedIndex != index) {
      setState(() => _selectedIndex = index);
    }
  }

  Future<void> _showAutoTypePicker({
    required int requestId,
    required String windowTitle,
    required String processName,
  }) async {
    if (!mounted) return;
    final session = ref.read(vaultSessionProvider);
    if (session.status != VaultAuthStatus.unlocked) return;

    final matched = AutoTypeService.matchItems(
      session.items,
      windowTitle: windowTitle,
      processName: processName,
    );
    final candidates = matched.isNotEmpty
        ? matched
        : session.items
              .where(
                (i) =>
                    !i.isDeleted &&
                    !i.payload.isArchived &&
                    i.payload.allowAutofill &&
                    (i.payload.username.isNotEmpty ||
                        i.payload.password.isNotEmpty) &&
                    (i.type == VaultItemType.websiteLogin ||
                        i.type == VaultItemType.appLogin),
              )
              .take(15)
              .toList();

    final picked = await showDialog<VaultItem>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(ui(ctx, "Auto-Type 自动键入 (Ctrl+Shift+A)")),
        content: SizedBox(
          width: 400,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                windowTitle.isNotEmpty
                    ? ui(ctx, "目标窗口：{0}", [windowTitle])
                    : ui(ctx, "目标进程：{0}", [processName]),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: Theme.of(ctx).textTheme.bodySmall,
              ),
              const SizedBox(height: 10),
              if (candidates.isEmpty)
                Text(ui(ctx, "暂无可键入的账号条目"))
              else
                ConstrainedBox(
                  constraints: const BoxConstraints(maxHeight: 280),
                  child: ListView.builder(
                    shrinkWrap: true,
                    itemCount: candidates.length,
                    itemBuilder: (_, idx) {
                      final item = candidates[idx];
                      return ListTile(
                        dense: true,
                        leading: const Icon(Icons.keyboard_alt_outlined),
                        title: Text(item.payload.title),
                        subtitle: Text(item.payload.username),
                        onTap: () => Navigator.of(ctx).pop(item),
                      );
                    },
                  ),
                ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: Text(ui(ctx, "取消")),
          ),
        ],
      ),
    );
    if (picked == null || !mounted) return;
    final current = ref.read(vaultSessionProvider);
    if (current.status != VaultAuthStatus.unlocked) return;
    final item = current.items
        .where((item) => item.id == picked.id)
        .firstOrNull;
    if (item == null ||
        item.isDeleted ||
        item.payload.isArchived ||
        !item.payload.allowAutofill) {
      return;
    }
    final sent = await AutoTypeService.performAutoType(
      requestId: requestId,
      username: item.payload.username,
      password: item.payload.password,
    );
    if (!sent && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(ui(context, "自动键入已停止，请确认目标窗口后重新触发。"))),
      );
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (VaultSessionNotifier.isWindows) return;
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
    final req = await ref
        .read(androidSecurityProvider)
        .getPendingAutofillRequest();
    if (req == null || !mounted) {
      await _checkPendingAutofillSave();
      return;
    }
    _autofillDialogOpen = true;
    await Navigator.of(context).push(
      PageRouteBuilder<void>(
        opaque: false,
        barrierColor: Colors.transparent,
        transitionDuration: const Duration(milliseconds: 220),
        reverseTransitionDuration: const Duration(milliseconds: 180),
        pageBuilder: (_, _, _) => AutofillPickerScreen(request: req),
        transitionsBuilder: (_, animation, _, child) {
          final curved = CurvedAnimation(
            parent: animation,
            curve: Curves.easeOutCubic,
          );
          return SlideTransition(
            position: Tween<Offset>(
              begin: const Offset(0, 1),
              end: Offset.zero,
            ).animate(curved),
            child: child,
          );
        },
      ),
    );
    _autofillDialogOpen = false;
    await _checkPendingAutofillSave();
  }

  Future<void> _checkPendingAutofillSave() async {
    if (_autofillDialogOpen || !mounted) return;
    final repo = ref.read(vaultRepositoryProvider);
    final defaultVault = repo.defaultVault;
    if (!repo.isUnlocked || defaultVault == null) return;

    final security = ref.read(androidSecurityProvider);
    _autofillDialogOpen = true;
    var returnToApp = false;
    try {
      final request = await security.takePendingAutofillSaveRequest();
      if (request == null) return;
      returnToApp = true;
      if (!mounted) return;

      final isWeb = request.webDomain.isNotEmpty;
      final targetUrl = isWeb
          ? 'https://${request.webDomain}'
          : 'androidapp://${request.packageName}';
      final defaultTitle = isWeb ? request.webDomain : request.packageName;
      final existing = request.findExisting(repo.listAllItems());
      var title = existing?.payload.title ?? defaultTitle;
      var username = request.username;
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(
            existing != null
                ? ui(ctx, "更新 SafeCode 中的密码？")
                : ui(ctx, "保存到 SafeCode？"),
          ),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                ui(ctx, "来源：{0}", [targetUrl]),
                style: Theme.of(ctx).textTheme.bodySmall,
              ),
              const SizedBox(height: 12),
              TextFormField(
                initialValue: title,
                onChanged: (value) => title = value,
                decoration: InputDecoration(
                  labelText: ui(ctx, "标题"),
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 10),
              TextFormField(
                initialValue: username,
                onChanged: (value) => username = value,
                decoration: InputDecoration(
                  labelText: ui(ctx, "账号 / 用户名"),
                  border: OutlineInputBorder(),
                ),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: Text(ui(ctx, "暂不保存")),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(true),
              child: Text(existing != null ? ui(ctx, "更新密码") : ui(ctx, "加密保存")),
            ),
          ],
        ),
      );

      if (confirmed != true || !mounted || !repo.isUnlocked) return;
      final savedTitle = title.trim().isEmpty ? defaultTitle : title.trim();
      if (existing != null && username.trim() == request.username.trim()) {
        final current = request.findExisting(repo.listAllItems());
        if (current == null ||
            current.id != existing.id ||
            current.updatedAt != existing.updatedAt) {
          return;
        }
        await repo.upsertItem(
          current.copyWith(
            payload: current.payload.copyWith(
              title: savedTitle,
              password: request.password,
            ),
            updatedAt: DateTime.now().toUtc(),
          ),
        );
      } else {
        await repo.createItem(
          vaultId: defaultVault.id,
          type: isWeb ? VaultItemType.websiteLogin : VaultItemType.appLogin,
          payload: VaultItemPayload(
            title: savedTitle,
            username: username.trim(),
            password: request.password,
            urls: [targetUrl],
          ),
        );
      }
      if (!mounted) return;
      ref.read(vaultSessionProvider.notifier).refreshAll();
      ref.read(autoSyncProvider.notifier).scheduleDebouncedSync();
    } catch (_) {
      if (mounted) {
        returnToApp = false;
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text(ui(context, "无法保存这次自动填充内容。"))));
      }
    } finally {
      _autofillDialogOpen = false;
      if (returnToApp) await security.finishAutofillSave();
    }
  }

  void _maybeShowRecoveryKeyDialog() {
    final session = ref.read(vaultSessionProvider);
    final code = session.pendingRecoveryCode;
    final postAction = session.pendingPostSetupAction;
    if (code == null || !mounted) return;

    // 从云端或本地备份恢复流程中，直接进入对应恢复页面，避免用空库的新恢复码弹窗打断用户。
    if (postAction == 'cloud_restore') {
      final notifier = ref.read(vaultSessionProvider.notifier);
      notifier.acknowledgeRecoveryCode();
      notifier.clearPostSetupAction();
      Navigator.of(context).push(
        SyncDevicesScreen.route(context, isRestoreFlow: true),
      );
      return;
    }
    if (postAction == 'local_restore') {
      final notifier = ref.read(vaultSessionProvider.notifier);
      notifier.acknowledgeRecoveryCode();
      notifier.clearPostSetupAction();
      Navigator.of(context).push(
        MaterialPageRoute<void>(
          builder: (_) => const ImportExportScreen(autoOpenLocalRestore: true),
        ),
      );
      return;
    }

    showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: Text(ui(ctx, "请妥善保存 256-bit 恢复码")),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              ui(
                ctx,
                "恢复密钥仅在忘记主密码时用于急救；登录新设备只需主密码配合云同步或加密备份，无需恢复密钥。\n若日后遗失，只要还能解锁软件，随时可在「设置 → 安全 → 重新生成恢复密钥」中更换。",
              ),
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
                  SnackBar(content: Text(ui(ctx, "恢复码已复制（30 秒后自动清除剪贴板）"))),
                );
              }
            },
            child: Text(ui(ctx, "复制")),
          ),
          FilledButton(
            onPressed: () {
              final notifier = ref.read(vaultSessionProvider.notifier);
              final postAction = ref
                  .read(vaultSessionProvider)
                  .pendingPostSetupAction;
              notifier.acknowledgeRecoveryCode();
              notifier.clearPostSetupAction();
              Navigator.of(ctx).pop();
              if (postAction == 'cloud_restore' && mounted) {
                Navigator.of(context).push(
                  SyncDevicesScreen.route(context, isRestoreFlow: true),
                );
              } else if (postAction == 'general_import' && mounted) {
                Navigator.of(context).push(
                  MaterialPageRoute<void>(
                    builder: (_) => const ImportExportScreen(),
                  ),
                );
              }
            },
            child: Text(ui(ctx, "我已妥善保存")),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final (locale, liquidGlass, navigationCollapsed) = ref.watch(
      appThemeProvider.select(
        (state) => (
          state.locale,
          state.liquidGlass,
          state.collapsedVaultPanels.contains('navigation'),
        ),
      ),
    );
    final s = AppStrings(locale);

    final pages = [
      _vaultPage,
      const GeneratorScreen(),
      const SecurityCenterScreen(),
      const SettingsScreen(),
    ];

    final navBar = TooltipVisibility(
      visible: false,
      child: NavigationBar(
        selectedIndex: _selectedIndex,
        onDestinationSelected: _selectDestination,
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

    return CallbackShortcuts(
      bindings: {
        const SingleActivator(LogicalKeyboardKey.digit1, control: true): () =>
            _selectDestination(0),
        const SingleActivator(LogicalKeyboardKey.digit2, control: true): () =>
            _selectDestination(1),
        const SingleActivator(LogicalKeyboardKey.digit3, control: true): () =>
            _selectDestination(2),
        const SingleActivator(LogicalKeyboardKey.digit4, control: true): () =>
            _selectDestination(3),
        const SingleActivator(LogicalKeyboardKey.keyL, control: true): () =>
            ref.read(vaultSessionProvider.notifier).lock(),
      },
      child: Focus(
        autofocus: true,
        child: Listener(
          behavior: HitTestBehavior.translucent,
          onPointerDown: (_) =>
              ref.read(vaultSessionProvider.notifier).recordUserActivity(),
          child: LayoutBuilder(
            builder: (context, constraints) {
              final isDesktopOrTablet = constraints.maxWidth >= 760;
              final canExpandSidebar = constraints.maxWidth >= 1080;
              final isWideDesktop = canExpandSidebar && !navigationCollapsed;

              if (isDesktopOrTablet) {
                final theme = Theme.of(context);
                final isDark = theme.brightness == Brightness.dark;
                final railBg = liquidGlass
                    ? (isDark
                          ? const Color(0x99111827)
                          : const Color(0xB8FFFFFF))
                    : theme.colorScheme.surfaceContainerLow;

                final navItems = [
                  (
                    icon: Icons.lock_outline_rounded,
                    selectedIcon: Icons.lock_rounded,
                    label: s.navVault,
                    shortcut: 'Ctrl+1',
                  ),
                  (
                    icon: Icons.password_outlined,
                    selectedIcon: Icons.password_rounded,
                    label: s.navGenerator,
                    shortcut: 'Ctrl+2',
                  ),
                  (
                    icon: Icons.shield_outlined,
                    selectedIcon: Icons.shield_rounded,
                    label: s.navSecurity,
                    shortcut: 'Ctrl+3',
                  ),
                  (
                    icon: Icons.settings_outlined,
                    selectedIcon: Icons.settings_rounded,
                    label: s.navSettings,
                    shortcut: 'Ctrl+4',
                  ),
                ];

                final desktopPages = [
                  _vaultPage,
                  Center(
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 880),
                      child: const GeneratorScreen(),
                    ),
                  ),
                  Center(
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 920),
                      child: const SecurityCenterScreen(),
                    ),
                  ),
                  Center(
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 880),
                      child: const SettingsScreen(),
                    ),
                  ),
                ];

                return Scaffold(
                  body: Row(
                    children: [
                      Container(
                        width: isWideDesktop ? 212 : 76,
                        decoration: BoxDecoration(
                          color: railBg,
                          border: Border(
                            right: BorderSide(
                              color: theme.colorScheme.outlineVariant
                                  .withValues(alpha: 0.45),
                              width: 0.8,
                            ),
                          ),
                        ),
                        child: SafeArea(
                          child: Column(
                            children: [
                              Padding(
                                padding: EdgeInsets.fromLTRB(
                                  isWideDesktop ? 16 : 12,
                                  18,
                                  isWideDesktop ? 16 : 12,
                                  16,
                                ),
                                child: Row(
                                  mainAxisAlignment: isWideDesktop
                                      ? MainAxisAlignment.start
                                      : MainAxisAlignment.center,
                                  children: [
                                    ClipRRect(
                                      borderRadius: BorderRadius.circular(11),
                                      child: Image.asset(
                                        'assets/icon/safecode_icon.png',
                                        width: 36,
                                        height: 36,
                                        fit: BoxFit.cover,
                                        errorBuilder: (_, _, _) => CircleAvatar(
                                          radius: 18,
                                          backgroundColor: theme
                                              .colorScheme
                                              .primaryContainer,
                                          child: Icon(
                                            Icons.shield_rounded,
                                            size: 20,
                                            color: theme.colorScheme.primary,
                                          ),
                                        ),
                                      ),
                                    ),
                                    if (isWideDesktop) ...[
                                      const SizedBox(width: 11),
                                      Expanded(
                                        child: Column(
                                          crossAxisAlignment:
                                              CrossAxisAlignment.start,
                                          children: [
                                            const Text(
                                              'SafeCode',
                                              style: TextStyle(
                                                fontWeight: FontWeight.w800,
                                                fontSize: 16,
                                                letterSpacing: -0.3,
                                              ),
                                            ),
                                            Text(
                                              ui(context, "零知识保险库"),
                                              style: theme.textTheme.labelSmall
                                                  ?.copyWith(
                                                    color: theme
                                                        .colorScheme
                                                        .onSurfaceVariant,
                                                  ),
                                            ),
                                          ],
                                        ),
                                      ),
                                    ],
                                  ],
                                ),
                              ),
                              if (canExpandSidebar)
                                Align(
                                  alignment: isWideDesktop
                                      ? Alignment.centerRight
                                      : Alignment.center,
                                  child: IconButton(
                                    tooltip: isWideDesktop
                                        ? ui(context, "折叠导航侧栏")
                                        : ui(context, "展开导航侧栏"),
                                    icon: Icon(
                                      isWideDesktop
                                          ? Icons.chevron_left_rounded
                                          : Icons.chevron_right_rounded,
                                    ),
                                    onPressed: () => ref
                                        .read(appThemeProvider.notifier)
                                        .toggleVaultPanel('navigation'),
                                  ),
                                ),
                              Expanded(
                                child: ListView.separated(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 10,
                                    vertical: 4,
                                  ),
                                  itemCount: navItems.length,
                                  separatorBuilder: (_, _) =>
                                      const SizedBox(height: 4),
                                  itemBuilder: (context, idx) {
                                    final item = navItems[idx];
                                    final selected = _selectedIndex == idx;
                                    return Tooltip(
                                      message: isWideDesktop
                                          ? '${item.label} (${item.shortcut})'
                                          : item.label,
                                      waitDuration: const Duration(
                                        milliseconds: 500,
                                      ),
                                      child: Material(
                                        color: selected
                                            ? theme.colorScheme.primary
                                                  .withValues(
                                                    alpha: isDark ? 0.22 : 0.13,
                                                  )
                                            : Colors.transparent,
                                        borderRadius: BorderRadius.circular(14),
                                        child: InkWell(
                                          borderRadius: BorderRadius.circular(
                                            14,
                                          ),
                                          onTap: () => _selectDestination(idx),
                                          child: Padding(
                                            padding: EdgeInsets.symmetric(
                                              horizontal: isWideDesktop
                                                  ? 12
                                                  : 0,
                                              vertical: 11,
                                            ),
                                            child: Row(
                                              mainAxisAlignment: isWideDesktop
                                                  ? MainAxisAlignment.start
                                                  : MainAxisAlignment.center,
                                              children: [
                                                Icon(
                                                  selected
                                                      ? item.selectedIcon
                                                      : item.icon,
                                                  size: 21,
                                                  color: selected
                                                      ? theme
                                                            .colorScheme
                                                            .primary
                                                      : theme
                                                            .colorScheme
                                                            .onSurfaceVariant,
                                                ),
                                                if (isWideDesktop) ...[
                                                  const SizedBox(width: 12),
                                                  Expanded(
                                                    child: Text(
                                                      item.label,
                                                      style: TextStyle(
                                                        fontWeight: selected
                                                            ? FontWeight.w700
                                                            : FontWeight.w500,
                                                        fontSize: 14,
                                                        color: selected
                                                            ? theme
                                                                  .colorScheme
                                                                  .primary
                                                            : theme
                                                                  .colorScheme
                                                                  .onSurface,
                                                      ),
                                                    ),
                                                  ),
                                                ],
                                              ],
                                            ),
                                          ),
                                        ),
                                      ),
                                    );
                                  },
                                ),
                              ),
                              Padding(
                                padding: const EdgeInsets.fromLTRB(
                                  10,
                                  8,
                                  10,
                                  14,
                                ),
                                child: Column(
                                  children: [
                                    Divider(
                                      height: 16,
                                      color: theme.colorScheme.outlineVariant
                                          .withValues(alpha: 0.45),
                                    ),
                                    Tooltip(
                                      message: liquidGlass
                                          ? ui(context, "关闭液态玻璃主题")
                                          : ui(context, "开启液态玻璃主题"),
                                      child: Material(
                                        color: Colors.transparent,
                                        borderRadius: BorderRadius.circular(12),
                                        child: InkWell(
                                          borderRadius: BorderRadius.circular(
                                            12,
                                          ),
                                          onTap: () => ref
                                              .read(appThemeProvider.notifier)
                                              .setLiquidGlass(
                                                !liquidGlass,
                                              ),
                                          child: Padding(
                                            padding: EdgeInsets.symmetric(
                                              horizontal: isWideDesktop
                                                  ? 12
                                                  : 0,
                                              vertical: 9,
                                            ),
                                            child: Row(
                                              mainAxisAlignment: isWideDesktop
                                                  ? MainAxisAlignment.start
                                                  : MainAxisAlignment.center,
                                              children: [
                                                Icon(
                                                    liquidGlass
                                                      ? Icons
                                                            .auto_awesome_rounded
                                                      : Icons
                                                            .auto_awesome_outlined,
                                                  size: 19,
                                                  color: liquidGlass
                                                      ? theme
                                                            .colorScheme
                                                            .primary
                                                      : theme
                                                            .colorScheme
                                                            .onSurfaceVariant,
                                                ),
                                                if (isWideDesktop) ...[
                                                  const SizedBox(width: 10),
                                                  Expanded(
                                                    child: Text(
                                                      ui(context, "液态玻璃"),
                                                      style: theme
                                                          .textTheme
                                                          .bodyMedium,
                                                    ),
                                                  ),
                                                ],
                                              ],
                                            ),
                                          ),
                                        ),
                                      ),
                                    ),
                                    const SizedBox(height: 4),
                                    Tooltip(
                                      message: VaultSessionNotifier.isWindows
                                          ? ui(context, "立即锁定保险库 (Ctrl+L)")
                                          : ui(context, "立即锁定 (Ctrl+L)"),
                                      child: Material(
                                        color: Colors.transparent,
                                        borderRadius: BorderRadius.circular(12),
                                        child: InkWell(
                                          borderRadius: BorderRadius.circular(
                                            12,
                                          ),
                                          onTap: () => ref
                                              .read(
                                                vaultSessionProvider.notifier,
                                              )
                                              .lock(),
                                          child: Padding(
                                            padding: EdgeInsets.symmetric(
                                              horizontal: isWideDesktop
                                                  ? 12
                                                  : 0,
                                              vertical: 9,
                                            ),
                                            child: Row(
                                              mainAxisAlignment: isWideDesktop
                                                  ? MainAxisAlignment.start
                                                  : MainAxisAlignment.center,
                                              children: [
                                                Icon(
                                                  Icons.lock_outline_rounded,
                                                  size: 19,
                                                  color: theme
                                                      .colorScheme
                                                      .onSurfaceVariant,
                                                ),
                                                if (isWideDesktop) ...[
                                                  const SizedBox(width: 10),
                                                  Expanded(
                                                    child: Text(
                                                      ui(context, "锁定保险库"),
                                                      style: theme
                                                          .textTheme
                                                          .bodyMedium,
                                                    ),
                                                  ),
                                                  Text(
                                                    'Ctrl+L',
                                                    style: theme
                                                        .textTheme
                                                        .labelSmall
                                                        ?.copyWith(
                                                          color: theme
                                                              .colorScheme
                                                              .outline,
                                                        ),
                                                  ),
                                                ],
                                              ],
                                            ),
                                          ),
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                      Expanded(
                        child: IndexedStack(
                          index: _selectedIndex,
                          children: desktopPages,
                        ),
                      ),
                    ],
                  ),
                );
              }

              return Scaffold(
                extendBody: liquidGlass,
                body: IndexedStack(index: _selectedIndex, children: pages),
                bottomNavigationBar: liquidGlass
                    ? LiquidGlassNavBar(
                        selectedIndex: _selectedIndex,
                        onDestinationSelected: _selectDestination,
                        destinations: [
                          LiquidGlassNavDestination(
                            icon: Icons.lock_outline_rounded,
                            selectedIcon: Icons.lock_rounded,
                            label: s.navVault,
                          ),
                          LiquidGlassNavDestination(
                            icon: Icons.password_outlined,
                            selectedIcon: Icons.password_rounded,
                            label: s.navGenerator,
                          ),
                          LiquidGlassNavDestination(
                            icon: Icons.shield_outlined,
                            selectedIcon: Icons.shield_rounded,
                            label: s.navSecurity,
                          ),
                          LiquidGlassNavDestination(
                            icon: Icons.settings_outlined,
                            selectedIcon: Icons.settings_rounded,
                            label: s.navSettings,
                          ),
                        ],
                      )
                    : navBar,
              );
            },
          ),
        ),
      ),
    );
  }
}
