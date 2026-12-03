import 'package:flutter/material.dart';

import '../../core/l10n/app_strings.dart';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/state/vault_providers.dart';
import '../../core/sync/sync_client.dart';

enum _SetupEntryMode {
  createFresh,
  restoreFromCloud,
  restoreFromLocal,
  importFromOther,
}

class SetupUnlockScreen extends ConsumerStatefulWidget {
  const SetupUnlockScreen({super.key, required this.isSetupMode});

  final bool isSetupMode;

  @override
  ConsumerState<SetupUnlockScreen> createState() => _SetupUnlockScreenState();
}

class _SetupUnlockScreenState extends ConsumerState<SetupUnlockScreen> {
  final _passwordController = TextEditingController();
  final _confirmController = TextEditingController();
  bool _obscure = true;
  bool _submitting = false;
  bool _autoAuthScheduled = false;
  late final AppLifecycleListener _lifecycle;

  /// 首次安装引导中用户选中的入口模式；null 表示停留在「选择开始方式」欢迎页。
  _SetupEntryMode? _selectedMode;

  @override
  void initState() {
    super.initState();
    _lifecycle = AppLifecycleListener(
      onResume: () {
        if (mounted && !widget.isSetupMode) setState(() {});
      },
    );
  }

  @override
  void dispose() {
    _lifecycle.dispose();
    _passwordController.dispose();
    _confirmController.dispose();
    super.dispose();
  }

  void _syncSecurityPolicy() {
    final themeState = ref.read(appThemeProvider);
    final notifier = ref.read(vaultSessionProvider.notifier);
    notifier.lockOnExit = themeState.lockOnExit;
    notifier.maxFailedAttemptsBeforeWipe =
        themeState.maxFailedAttemptsBeforeWipe;
  }

  Future<void> _submit() async {
    _syncSecurityPolicy();
    final password = _passwordController.text;
    if (widget.isSetupMode) {
      final mode = _selectedMode ?? _SetupEntryMode.createFresh;
      final isCloudRestore = mode == _SetupEntryMode.restoreFromCloud;
      if (isCloudRestore) {
        if (password.isEmpty) {
          _showSnack(ui(context, "请输入原设备的 SafeCode 主密码"));
          return;
        }
      } else {
        if (password.length < 8) {
          _showSnack(ui(context, "主密码长度不能少于 8 位"));
          return;
        }
        if (password != _confirmController.text) {
          _showSnack(ui(context, "两次输入的主密码不一致"));
          return;
        }
      }

      setState(() => _submitting = true);
      final postAction = switch (mode) {
        _SetupEntryMode.createFresh => null,
        _SetupEntryMode.restoreFromCloud => 'cloud_restore',
        _SetupEntryMode.restoreFromLocal => 'local_restore',
        _SetupEntryMode.importFromOther => 'general_import',
      };
      final ok = await ref
          .read(vaultSessionProvider.notifier)
          .initializeVault(password, postSetupAction: postAction);
      if (mounted) {
        setState(() => _submitting = false);
        if (ok) {
          _passwordController.clear();
          _confirmController.clear();
        }
      }
    } else {
      if (password.isEmpty) return;
      setState(() => _submitting = true);
      final ok = await ref.read(vaultSessionProvider.notifier).unlock(password);
      if (mounted) {
        setState(() => _submitting = false);
        if (ok) {
          _passwordController.clear();
        }
      }
    }
  }

  Future<void> _unlockBiometric() async {
    if (_submitting) return;
    setState(() => _submitting = true);
    await ref.read(vaultSessionProvider.notifier).unlockWithBiometric();
    if (mounted) setState(() => _submitting = false);
  }

  Future<void> _unlockPrefix() async {
    if (_submitting) return;
    final input = _passwordController.text;
    final runeCount = input.runes.length;
    if (runeCount == 0) return;
    // 若用户在快捷解锁页直接输入了完整主密码（超过 4 位），自动转为完整主密码解锁，避免点击无反应。
    if (runeCount > 4) {
      await _submit();
      return;
    }
    if (runeCount < 4) {
      _showSnack(ui(context, "请输入主密码前 4 位，或直接输入完整主密码"));
      return;
    }
    setState(() => _submitting = true);
    _passwordController.clear();
    await ref.read(vaultSessionProvider.notifier).unlockWithQuickPrefix(input);
    if (mounted) setState(() => _submitting = false);
  }

  Future<void> _showRecoveryDialog() async {
    final codeCtrl = TextEditingController();
    final newPwdCtrl = TextEditingController();
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(ui(ctx, "使用 256-bit 恢复码重置主密码")),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            TextField(
              controller: codeCtrl,
              decoration: InputDecoration(
                labelText: ui(ctx, "恢复码 (XXXX-XXXX-...)"),
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: newPwdCtrl,
              obscureText: true,
              decoration: InputDecoration(
                labelText: ui(ctx, "新主密码（至少 8 位）"),
                border: OutlineInputBorder(),
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: Text(ui(ctx, "取消")),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: Text(ui(ctx, "重置并解锁")),
          ),
        ],
      ),
    );
    if (confirmed == true && mounted) {
      final notifier = ref.read(vaultSessionProvider.notifier);
      var rotateCloud = true;
      try {
        final config = await ref
            .read(appThemeProvider.notifier)
            .loadSyncConfig();
        rotateCloud = config.provider != CloudSyncProvider.none;
      } catch (_) {
        // If secure storage is unavailable, protect any configured snapshot on next sync.
      }
      if (mounted) {
        final recovered = await notifier.recoverWithRecoveryKey(
          codeCtrl.text.trim(),
          newPwdCtrl.text,
          rotateCloudPasswordAfterRecovery: rotateCloud,
        );
        if (recovered && rotateCloud && mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(content: Text(ui(context, "本地主密码已重置。请连接云端同步，以更新云端加密。"))),
          );
        }
      }
    }
    codeCtrl.dispose();
    newPwdCtrl.dispose();
  }

  Future<void> _confirmDeleteLocalVault() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        icon: Icon(
          Icons.delete_forever_rounded,
          color: Theme.of(ctx).colorScheme.error,
          size: 32,
        ),
        title: Text(ui(ctx, "删除本地密码库")),
        content: Text(
          ui(
            ctx,
            "确定要删除本机保存的 SafeCode 密码库吗？\n\n• 本机未同步的密码条目、附件与设备通行密钥将被永久清除。\n• 云端网盘（如坚果云 WebDAV）里的加密备份不受影响。\n• 删除后将返回初始引导页，可重新选择「从云端恢复」或「创建新保险库」。",
          ),
          style: TextStyle(height: 1.45),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: Text(ui(ctx, "取消")),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(ctx).colorScheme.error,
              foregroundColor: Theme.of(ctx).colorScheme.onError,
            ),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: Text(ui(ctx, "确认删除")),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;

    setState(() => _submitting = true);
    try {
      await ref
          .read(vaultSessionProvider.notifier)
          .eraseAllLocalData(includeDevicePasskeys: true);
      // 重置本地同步版本号，避免删除后从云端恢复被旧版本号拦截
      final syncCfg = ref.read(appThemeProvider).syncConfig;
      await ref
          .read(appThemeProvider.notifier)
          .setSyncConfig(
            syncCfg.copyWith(highestSeenRevision: 0, clearLastSyncAt: true),
          );
      if (mounted) {
        _passwordController.clear();
        _confirmController.clear();
        setState(() {
          _selectedMode = null;
          _submitting = false;
        });
        _showSnack(ui(context, "已删除本地密码库，请重新创建或从云端恢复"));
      }
    } catch (e) {
      if (mounted) {
        setState(() => _submitting = false);
        _showSnack(ui(context, "删除本地密码库失败：{0}", [e]));
      }
    }
  }

  void _showSnack(String msg) {
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
  }

  void _selectSetupMode(_SetupEntryMode mode) {
    setState(() {
      _selectedMode = mode;
      _passwordController.clear();
      _confirmController.clear();
      _obscure = true;
    });
  }

  Color _strengthColor(int score, ColorScheme scheme) {
    if (score < 40) return scheme.error;
    if (score < 70) return Colors.orange;
    return Colors.green;
  }

  String _strengthLabel(int score) {
    if (score < 40) return ui(context, "较弱");
    if (score < 70) return ui(context, "一般");
    if (score < 88) return ui(context, "较强");
    return ui(context, "极强");
  }

  Widget _buildBrandIcon(ThemeData theme, double size) {
    return Container(
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(size * 0.26),
        boxShadow: [
          BoxShadow(
            color: theme.colorScheme.primary.withValues(alpha: 0.22),
            blurRadius: 24,
            offset: const Offset(0, 10),
          ),
        ],
      ),
      child: ClipRRect(
        borderRadius: BorderRadius.circular(size * 0.26),
        child: Image.asset(
          'assets/icon/safecode_icon.png',
          width: size,
          height: size,
          fit: BoxFit.cover,
          errorBuilder: (_, _, _) => Container(
            width: size,
            height: size,
            decoration: BoxDecoration(
              color: theme.colorScheme.primaryContainer,
              borderRadius: BorderRadius.circular(size * 0.26),
            ),
            child: Icon(
              Icons.shield_rounded,
              size: size * 0.54,
              color: theme.colorScheme.primary,
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildModeOptionCard({
    required ThemeData theme,
    required IconData icon,
    required String title,
    required String subtitle,
    required VoidCallback onTap,
    bool highlighted = false,
  }) {
    final scheme = theme.colorScheme;
    final bgColor = highlighted
        ? scheme.primaryContainer.withValues(alpha: 0.42)
        : scheme.surfaceContainerLow;
    final borderColor = highlighted
        ? scheme.primary.withValues(alpha: 0.45)
        : scheme.outlineVariant.withValues(alpha: 0.65);

    return Material(
      color: bgColor,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(18),
        side: BorderSide(color: borderColor, width: highlighted ? 1.3 : 1),
      ),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 16),
          child: Row(
            children: [
              Container(
                width: 44,
                height: 44,
                decoration: BoxDecoration(
                  color: highlighted
                      ? scheme.primary
                      : scheme.primaryContainer.withValues(alpha: 0.85),
                  borderRadius: BorderRadius.circular(13),
                ),
                child: Icon(
                  icon,
                  size: 22,
                  color: highlighted ? scheme.onPrimary : scheme.primary,
                ),
              ),
              const SizedBox(width: 14),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      title,
                      style: theme.textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w700,
                        height: 1.25,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      subtitle,
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: scheme.onSurfaceVariant,
                        height: 1.4,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              Icon(Icons.chevron_right_rounded, color: scheme.onSurfaceVariant),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildSetupWelcome(ThemeData theme) {
    final scheme = theme.colorScheme;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Center(child: _buildBrandIcon(theme, 76)),
        const SizedBox(height: 18),
        Text(
          ui(context, "欢迎使用 SafeCode"),
          textAlign: TextAlign.center,
          style: theme.textTheme.headlineSmall?.copyWith(
            fontWeight: FontWeight.w800,
            letterSpacing: -0.3,
          ),
        ),
        const SizedBox(height: 6),
        Text(
          ui(context, "零知识端到端加密 · 全平台安全同步"),
          textAlign: TextAlign.center,
          style: theme.textTheme.bodyMedium?.copyWith(
            color: scheme.onSurfaceVariant,
          ),
        ),
        const SizedBox(height: 28),
        _buildModeOptionCard(
          theme: theme,
          icon: Icons.add_moderator_rounded,
          title: ui(context, "创建新保险库"),
          subtitle: ui(context, "首次使用，设置主密码开始安全管理账号"),
          highlighted: true,
          onTap: () => _selectSetupMode(_SetupEntryMode.createFresh),
        ),
        const SizedBox(height: 12),
        _buildModeOptionCard(
          theme: theme,
          icon: Icons.cloud_download_rounded,
          title: ui(context, "从云端恢复"),
          subtitle: ui(
            context,
            "连接 WebDAV、Google Drive、OneDrive 或 Dropbox 恢复已有数据",
          ),
          onTap: () => _selectSetupMode(_SetupEntryMode.restoreFromCloud),
        ),
        const SizedBox(height: 12),
        _buildModeOptionCard(
          theme: theme,
          icon: Icons.restore_page_rounded,
          title: ui(context, "从本地备份恢复"),
          subtitle: ui(
            context,
            "导入本地加密备份（仅密码库或含云同步/设置的完整软件备份）",
          ),
          onTap: () => _selectSetupMode(_SetupEntryMode.restoreFromLocal),
        ),
        const SizedBox(height: 12),
        _buildModeOptionCard(
          theme: theme,
          icon: Icons.drive_file_move_rounded,
          title: ui(context, "从其他密码库导入"),
          subtitle: ui(
            context,
            "支持 SafeInCloud、SafeCode 备份、1Password、Bitwarden、KeePass 等",
          ),
          onTap: () => _selectSetupMode(_SetupEntryMode.importFromOther),
        ),
        const SizedBox(height: 22),
        Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(
              Icons.verified_user_outlined,
              size: 15,
              color: scheme.onSurfaceVariant,
            ),
            const SizedBox(width: 6),
            Flexible(
              child: Text(
                ui(context, "本地 Argon2id + XChaCha20-Poly1305 加密，主密码永不离机"),
                textAlign: TextAlign.center,
                style: theme.textTheme.labelSmall?.copyWith(
                  color: scheme.onSurfaceVariant,
                  height: 1.4,
                ),
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildSetupForm(
    ThemeData theme,
    VaultSessionState session,
    _SetupEntryMode mode,
  ) {
    final scheme = theme.colorScheme;
    final generator = ref.watch(passwordGeneratorProvider);
    final isCloudRestore = mode == _SetupEntryMode.restoreFromCloud;
    final strength = !isCloudRestore
        ? generator.evaluateStrength(_passwordController.text)
        : null;

    final (title, subtitle, buttonIcon, buttonLabel) = switch (mode) {
      _SetupEntryMode.createFresh => (
        ui(context, "创建新保险库"),
        ui(context, "请设置一个高强度主密码（至少 8 位），它将用于加密您的所有数据。"),
        Icons.lock_outline_rounded,
        ui(context, "创建加密保险库"),
      ),
      _SetupEntryMode.restoreFromCloud => (
        ui(context, "从云端恢复保险库"),
        ui(context, "请输入原设备的 SafeCode 主密码。下一步将连接您的云盘，自动拉取并解密所有数据。"),
        Icons.cloud_download_rounded,
        ui(context, "下一步：连接云端"),
      ),
      _SetupEntryMode.restoreFromLocal => (
        ui(context, "从本地备份恢复"),
        ui(context, "先为本机设置主密码（至少 8 位），下一步即可选择本地加密备份文件恢复密码库或完整软件数据。"),
        Icons.restore_page_rounded,
        ui(context, "下一步：选择本地备份"),
      ),
      _SetupEntryMode.importFromOther => (
        ui(context, "从其他密码库导入"),
        ui(context, "先为 SafeCode 设置主密码，创建完成后将立即进入统一恢复与导入页面。"),
        Icons.file_download_outlined,
        ui(context, "创建并前往导入"),
      ),
    };

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            IconButton.filledTonal(
              tooltip: ui(context, "返回重选"),
              onPressed: _submitting
                  ? null
                  : () => setState(() => _selectedMode = null),
              icon: const Icon(Icons.arrow_back_rounded, size: 20),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Text(
                title,
                style: theme.textTheme.titleLarge?.copyWith(
                  fontWeight: FontWeight.w800,
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 14),
        Container(
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: scheme.primaryContainer.withValues(alpha: 0.36),
            borderRadius: BorderRadius.circular(14),
          ),
          child: Text(
            subtitle,
            style: theme.textTheme.bodySmall?.copyWith(
              color: scheme.onSurface,
              height: 1.5,
            ),
          ),
        ),
        const SizedBox(height: 20),
        TextField(
          controller: _passwordController,
          obscureText: _obscure,
          autofocus: true,
          onChanged: (_) => setState(() {}),
          onSubmitted: (_) => _submit(),
          decoration: InputDecoration(
            labelText: isCloudRestore
                ? ui(context, "原设备 SafeCode 主密码")
                : ui(context, "设置主密码"),
            prefixIcon: const Icon(Icons.key_rounded),
            suffixIcon: IconButton(
              icon: Icon(
                _obscure
                    ? Icons.visibility_rounded
                    : Icons.visibility_off_rounded,
              ),
              onPressed: () => setState(() => _obscure = !_obscure),
            ),
            border: const OutlineInputBorder(),
          ),
        ),
        if (!isCloudRestore && strength != null) ...[
          const SizedBox(height: 12),
          ClipRRect(
            borderRadius: BorderRadius.circular(4),
            child: LinearProgressIndicator(
              value: _passwordController.text.isEmpty
                  ? 0
                  : (strength.score / 100.0).clamp(0.05, 1.0),
              minHeight: 6,
              color: _strengthColor(strength.score, scheme),
              backgroundColor: scheme.surfaceContainerHighest,
            ),
          ),
          const SizedBox(height: 6),
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Text(
                _passwordController.text.isEmpty
                    ? ui(context, "建议包含大小写字母、数字与符号")
                    : ui(context, "密码强度：{0}", [_strengthLabel(strength.score)]),
                style: theme.textTheme.bodySmall?.copyWith(
                  color: _passwordController.text.isEmpty
                      ? scheme.onSurfaceVariant
                      : _strengthColor(strength.score, scheme),
                  fontWeight: FontWeight.w600,
                ),
              ),
              if (_passwordController.text.isNotEmpty)
                Text(
                  '${strength.score}/100 · ${strength.entropyBits} bits',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: scheme.onSurfaceVariant,
                  ),
                ),
            ],
          ),
          const SizedBox(height: 16),
          TextField(
            controller: _confirmController,
            obscureText: _obscure,
            onSubmitted: (_) => _submit(),
            decoration: InputDecoration(
              labelText: ui(context, "再次输入以确认主密码"),
              prefixIcon: Icon(Icons.check_circle_outline),
              border: OutlineInputBorder(),
            ),
          ),
        ],
        if (session.errorMessage != null) ...[
          const SizedBox(height: 12),
          Text(
            session.errorMessage!,
            style: TextStyle(color: scheme.error, height: 1.4),
          ),
        ],
        const SizedBox(height: 22),
        SizedBox(
          height: 48,
          child: FilledButton.icon(
            onPressed: _submitting ? null : _submit,
            icon: _submitting
                ? const SizedBox(
                    width: 18,
                    height: 18,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : Icon(buttonIcon, size: 20),
            label: Text(
              buttonLabel,
              style: const TextStyle(fontWeight: FontWeight.w600),
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildUnlockForm(ThemeData theme, VaultSessionState session) {
    final scheme = theme.colorScheme;
    final notifier = ref.read(vaultSessionProvider.notifier);
    if (!_autoAuthScheduled &&
        !_submitting &&
        notifier.automaticAuthentication != null &&
        WidgetsBinding.instance.lifecycleState == AppLifecycleState.resumed) {
      _autoAuthScheduled = true;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        _autoAuthScheduled = false;
        if (!mounted ||
            _submitting ||
            WidgetsBinding.instance.lifecycleState !=
                AppLifecycleState.resumed) {
          return;
        }
        final method = notifier.automaticAuthentication;
        if (method == null) return;
        notifier.consumeAutomaticAuthentication();
        _unlockBiometric();
      });
    }
    final availableMethods = <String>[
      'password',
      if (notifier.canUseQuickPrefix) 'prefix',
      if (session.biometricEnrolled) 'biometric',
    ];
    final activeMethod =
        availableMethods.contains(session.preferredUnlockMethod)
        ? session.preferredUnlockMethod
        : 'password';
    final useBioDefault = activeMethod == 'biometric';
    final usePrefix = activeMethod == 'prefix';
    final submit = switch (activeMethod) {
      'prefix' => _unlockPrefix,
      'biometric' => _unlockBiometric,
      _ => _submit,
    };

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Center(child: _buildBrandIcon(theme, 72)),
        const SizedBox(height: 16),
        Text(
          'SafeCode',
          textAlign: TextAlign.center,
          style: theme.textTheme.headlineSmall?.copyWith(
            fontWeight: FontWeight.w800,
            letterSpacing: -0.3,
          ),
        ),
        const SizedBox(height: 22),
        if (availableMethods.length > 1) ...[
          SegmentedButton<String>(
            showSelectedIcon: false,
            segments: [
              ButtonSegment(
                value: 'password',
                icon: Icon(Icons.key_rounded, size: 17),
                label: Text(ui(context, "主密码")),
              ),
              if (notifier.canUseQuickPrefix)
                ButtonSegment(
                  value: 'prefix',
                  label: Text(ui(context, "快捷解锁")),
                ),
              if (session.biometricEnrolled)
                ButtonSegment(
                  value: 'biometric',
                  icon: Icon(Icons.fingerprint_rounded, size: 17),
                  label: Text(ui(context, "生物识别")),
                ),
            ],
            selected: {activeMethod},
            onSelectionChanged: _submitting
                ? null
                : (s) {
                    _passwordController.clear();
                    notifier.setPreferredUnlockMethod(s.first);
                  },
          ),
          const SizedBox(height: 18),
        ],
        if (!useBioDefault)
          TextField(
            controller: _passwordController,
            obscureText: _obscure,
            autocorrect: false,
            enableSuggestions: false,
            enabled: !_submitting,
            onSubmitted: (_) => submit(),
            decoration: InputDecoration(
              labelText: usePrefix ? ui(context, "主密码前四位") : ui(context, "主密码"),
              prefixIcon: const Icon(Icons.key_rounded),
              suffixIcon: IconButton(
                icon: Icon(
                  _obscure
                      ? Icons.visibility_rounded
                      : Icons.visibility_off_rounded,
                ),
                onPressed: () => setState(() => _obscure = !_obscure),
              ),
              border: const OutlineInputBorder(),
            ),
          ),
        if (session.errorMessage != null) ...[
          const SizedBox(height: 12),
          Text(
            session.errorMessage!,
            style: TextStyle(color: scheme.error, height: 1.4),
          ),
        ],
        const SizedBox(height: 20),
        SizedBox(
          height: 48,
          child: FilledButton.icon(
            onPressed: _submitting ? null : submit,
            icon: _submitting
                ? const SizedBox(
                    width: 18,
                    height: 18,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : Icon(
                    useBioDefault
                        ? Icons.fingerprint_rounded
                        : Icons.lock_open_rounded,
                  ),
            label: Text(switch (activeMethod) {
              'prefix' => ui(context, "使用密码前四位解锁"),
              'biometric' => ui(context, "使用生物识别解锁"),
              _ => ui(context, "解锁保险库"),
            }),
          ),
        ),
        const SizedBox(height: 8),
        TextButton(
          onPressed: _submitting ? null : _showRecoveryDialog,
          child: Text(ui(context, "忘记主密码？使用恢复码重置")),
        ),
        if (session.errorMessage != null) ...[
          const SizedBox(height: 6),
          OutlinedButton.icon(
            style: OutlinedButton.styleFrom(
              foregroundColor: scheme.error,
              side: BorderSide(color: scheme.error.withValues(alpha: 0.5)),
            ),
            onPressed: _submitting ? null : _confirmDeleteLocalVault,
            icon: const Icon(Icons.delete_outline_rounded, size: 18),
            label: Text(ui(context, "打不开？删除本地密码库并重新开始")),
          ),
        ] else
          TextButton.icon(
            style: TextButton.styleFrom(
              foregroundColor: scheme.error.withValues(alpha: 0.85),
            ),
            onPressed: _submitting ? null : _confirmDeleteLocalVault,
            icon: const Icon(Icons.delete_outline_rounded, size: 17),
            label: Text(ui(context, "删除本地密码库")),
          ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final session = ref.watch(vaultSessionProvider);
    ref.watch(appThemeProvider.select((s) => s.clientSecurity));
    final theme = Theme.of(context);
    final isDark = theme.brightness == Brightness.dark;
    final liquidGlass = ref.watch(
      appThemeProvider.select((s) => s.liquidGlass),
    );

    return Scaffold(
      body: Container(
        decoration: liquidGlass
            ? null
            : BoxDecoration(
                gradient: LinearGradient(
                  begin: Alignment.topCenter,
                  end: Alignment.bottomCenter,
                  colors: isDark
                      ? const [Color(0xFF0E1320), Color(0xFF0A0D14)]
                      : [
                          theme.colorScheme.primaryContainer.withValues(
                            alpha: 0.25,
                          ),
                          theme.scaffoldBackgroundColor,
                        ],
                ),
              ),
        child: SafeArea(
          child: Center(
            child: SingleChildScrollView(
              padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 24),
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 460),
                child: Card(
                  elevation: 0,
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(28),
                    side: BorderSide(
                      color: theme.colorScheme.outlineVariant.withValues(
                        alpha: 0.55,
                      ),
                    ),
                  ),
                  child: Padding(
                    padding: const EdgeInsets.fromLTRB(22, 28, 22, 24),
                    child: AnimatedSwitcher(
                      duration: const Duration(milliseconds: 220),
                      child: KeyedSubtree(
                        key: ValueKey(
                          widget.isSetupMode
                              ? 'setup-${_selectedMode?.name ?? 'welcome'}'
                              : 'unlock',
                        ),
                        child: widget.isSetupMode
                            ? (_selectedMode == null
                                  ? _buildSetupWelcome(theme)
                                  : _buildSetupForm(
                                      theme,
                                      session,
                                      _selectedMode!,
                                    ))
                            : _buildUnlockForm(theme, session),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
