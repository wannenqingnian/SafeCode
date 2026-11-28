import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/state/vault_providers.dart';

enum _SetupEntryMode { createFresh, importSic, importOther }

class SetupUnlockScreen extends ConsumerStatefulWidget {
  const SetupUnlockScreen({
    super.key,
    required this.isSetupMode,
  });

  final bool isSetupMode;

  @override
  ConsumerState<SetupUnlockScreen> createState() => _SetupUnlockScreenState();
}

class _SetupUnlockScreenState extends ConsumerState<SetupUnlockScreen> {
  final _passwordController = TextEditingController();
  final _confirmController = TextEditingController();
  final _pinController = TextEditingController();
  bool _obscure = true;
  bool _submitting = false;
  _SetupEntryMode _setupEntryMode = _SetupEntryMode.createFresh;

  @override
  void dispose() {
    _passwordController.dispose();
    _confirmController.dispose();
    _pinController.dispose();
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
      if (password.length < 8) {
        _showSnack('主密码长度不能少于 8 位');
        return;
      }
      if (password != _confirmController.text) {
        _showSnack('两次输入的主密码不一致');
        return;
      }
      setState(() => _submitting = true);
      final postAction = switch (_setupEntryMode) {
        _SetupEntryMode.createFresh => null,
        _SetupEntryMode.importSic => 'sic_import',
        _SetupEntryMode.importOther => 'general_import',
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

  Future<void> _submitPin() async {
    _syncSecurityPolicy();
    final pin = _pinController.text.trim();
    if (pin.length < 4) return;
    setState(() => _submitting = true);
    final ok = await ref.read(vaultSessionProvider.notifier).unlockWithPin(pin);
    if (mounted) {
      setState(() => _submitting = false);
      if (ok) {
        _pinController.clear();
      }
    }
  }

  Future<void> _unlockBiometric() async {
    setState(() => _submitting = true);
    await ref.read(vaultSessionProvider.notifier).unlockWithBiometric();
    if (mounted) setState(() => _submitting = false);
  }

  Future<void> _showRecoveryDialog() async {
    final codeCtrl = TextEditingController();
    final newPwdCtrl = TextEditingController();
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('使用 256-bit 恢复码重置主密码'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            TextField(
              controller: codeCtrl,
              decoration: const InputDecoration(
                labelText: '恢复码 (XXXX-XXXX-...)',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: newPwdCtrl,
              obscureText: true,
              decoration: const InputDecoration(
                labelText: '新主密码（至少 8 位）',
                border: OutlineInputBorder(),
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('重置并解锁'),
          ),
        ],
      ),
    );
    if (confirmed == true) {
      await ref
          .read(vaultSessionProvider.notifier)
          .recoverWithRecoveryKey(codeCtrl.text.trim(), newPwdCtrl.text);
    }
    codeCtrl.dispose();
    newPwdCtrl.dispose();
  }

  void _showSnack(String msg) {
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
  }

  @override
  Widget build(BuildContext context) {
    final session = ref.watch(vaultSessionProvider);
    final generator = ref.watch(passwordGeneratorProvider);
    final strength = widget.isSetupMode
        ? generator.evaluateStrength(_passwordController.text)
        : null;
    final theme = Theme.of(context);
    final availableMethods = <String>[
      'password',
      if (session.pinEnrolled) 'pin',
      if (session.biometricEnrolled) 'biometric',
    ];
    final activeMethod = availableMethods.contains(session.preferredUnlockMethod)
        ? session.preferredUnlockMethod
        : 'password';
    final useBioDefault = !widget.isSetupMode && activeMethod == 'biometric';
    final usePinDefault = !widget.isSetupMode && activeMethod == 'pin';

    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 420),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Center(
                    child: Container(
                      width: 76,
                      height: 76,
                      decoration: BoxDecoration(
                        color: theme.colorScheme.primaryContainer
                            .withValues(alpha: 0.7),
                        borderRadius: BorderRadius.circular(22),
                      ),
                      child: Icon(
                        Icons.shield_rounded,
                        size: 42,
                        color: theme.colorScheme.primary,
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),
                  Text(
                    'SafeCode',
                    textAlign: TextAlign.center,
                    style: theme.textTheme.headlineMedium?.copyWith(
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    widget.isSetupMode
                        ? '创建新保险库，或从其他软件还原'
                        : '选择解锁方式（自动记住上次选项）',
                    textAlign: TextAlign.center,
                    style: theme.textTheme.bodyMedium?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                  const SizedBox(height: 20),
                  if (widget.isSetupMode) ...[
                    SegmentedButton<_SetupEntryMode>(
                      segments: const [
                        ButtonSegment(
                          value: _SetupEntryMode.createFresh,
                          label: Text('新建库'),
                        ),
                        ButtonSegment(
                          value: _SetupEntryMode.importSic,
                          label: Text('SafeInCloud'),
                        ),
                        ButtonSegment(
                          value: _SetupEntryMode.importOther,
                          label: Text('其他还原'),
                        ),
                      ],
                      selected: {_setupEntryMode},
                      onSelectionChanged: (s) =>
                          setState(() => _setupEntryMode = s.first),
                    ),
                    const SizedBox(height: 12),
                  ] else if (availableMethods.length > 1) ...[
                    SegmentedButton<String>(
                      showSelectedIcon: false,
                      segments: [
                        const ButtonSegment(
                          value: 'password',
                          icon: Icon(Icons.key_rounded, size: 18),
                          label: Text('主密码'),
                        ),
                        if (session.pinEnrolled)
                          const ButtonSegment(
                            value: 'pin',
                            icon: Icon(Icons.dialpad_rounded, size: 18),
                            label: Text('PIN 码'),
                          ),
                        if (session.biometricEnrolled)
                          const ButtonSegment(
                            value: 'biometric',
                            icon: Icon(Icons.fingerprint_rounded, size: 18),
                            label: Text('生物识别'),
                          ),
                      ],
                      selected: {activeMethod},
                      onSelectionChanged: (s) {
                        ref
                            .read(vaultSessionProvider.notifier)
                            .setPreferredUnlockMethod(s.first);
                      },
                    ),
                    const SizedBox(height: 12),
                  ],
                  Card(
                    elevation: 0,
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(16),
                      side: BorderSide(color: theme.colorScheme.outlineVariant),
                    ),
                    child: Padding(
                      padding: const EdgeInsets.all(20),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          if (widget.isSetupMode &&
                              _setupEntryMode != _SetupEntryMode.createFresh) ...[
                            Container(
                              padding: const EdgeInsets.all(10),
                              decoration: BoxDecoration(
                                color: theme.colorScheme.primaryContainer
                                    .withValues(alpha: 0.4),
                                borderRadius: BorderRadius.circular(10),
                              ),
                              child: Text(
                                _setupEntryMode == _SetupEntryMode.importSic
                                    ? '请先为新 SafeCode 保险库设置主密码，创建完成后将立即打开 SafeInCloud 原生备份 (.db/XML/CSV) 导入向导。'
                                    : '请先为新 SafeCode 保险库设置主密码，创建完成后将立即进入备份还原与主流密码软件导入页面。',
                                style: theme.textTheme.bodySmall,
                              ),
                            ),
                            const SizedBox(height: 14),
                          ],
                          if (usePinDefault) ...[
                            TextField(
                              controller: _pinController,
                              keyboardType: TextInputType.number,
                              obscureText: true,
                              maxLength: 8,
                              onSubmitted: (_) => _submitPin(),
                              decoration: const InputDecoration(
                                labelText: '输入 4~8 位 PIN 码',
                                prefixIcon: Icon(Icons.dialpad_rounded),
                                border: OutlineInputBorder(),
                              ),
                            ),
                          ] else if (!useBioDefault) ...[
                            TextField(
                              controller: _passwordController,
                              obscureText: _obscure,
                              onChanged: (_) => setState(() {}),
                              onSubmitted: (_) => _submit(),
                              decoration: InputDecoration(
                                labelText:
                                    widget.isSetupMode ? '设置 SafeCode 主密码' : '主密码',
                                prefixIcon: const Icon(Icons.key_rounded),
                                suffixIcon: IconButton(
                                  icon: Icon(
                                    _obscure
                                        ? Icons.visibility_rounded
                                        : Icons.visibility_off_rounded,
                                  ),
                                  onPressed: () =>
                                      setState(() => _obscure = !_obscure),
                                ),
                                border: const OutlineInputBorder(),
                              ),
                            ),
                            if (widget.isSetupMode && strength != null) ...[
                              const SizedBox(height: 12),
                              LinearProgressIndicator(
                                value: strength.score / 100.0,
                                minHeight: 6,
                                borderRadius: BorderRadius.circular(4),
                              ),
                              const SizedBox(height: 6),
                              Text(
                                '强度评分: ${strength.score}/100 (${strength.entropyBits} bits)',
                                style: theme.textTheme.bodySmall,
                              ),
                              const SizedBox(height: 16),
                              TextField(
                                controller: _confirmController,
                                obscureText: _obscure,
                                onSubmitted: (_) => _submit(),
                                decoration: const InputDecoration(
                                  labelText: '确认主密码',
                                  prefixIcon: Icon(Icons.check_circle_outline),
                                  border: OutlineInputBorder(),
                                ),
                              ),
                            ],
                          ],
                          if (session.errorMessage != null) ...[
                            const SizedBox(height: 12),
                            Text(
                              session.errorMessage!,
                              style: TextStyle(color: theme.colorScheme.error),
                            ),
                          ],
                          const SizedBox(height: 20),
                          if (useBioDefault)
                            FilledButton.icon(
                              onPressed: _submitting ? null : _unlockBiometric,
                              icon: const Icon(Icons.fingerprint_rounded),
                              label: const Text('使用生物识别解锁（上次默认）'),
                            )
                          else if (usePinDefault)
                            FilledButton.icon(
                              onPressed: _submitting ? null : _submitPin,
                              icon: const Icon(Icons.dialpad_rounded),
                              label: const Text('使用 PIN 码解锁'),
                            )
                          else
                            FilledButton.icon(
                              onPressed: _submitting ? null : _submit,
                              icon: _submitting
                                  ? const SizedBox(
                                      width: 18,
                                      height: 18,
                                      child: CircularProgressIndicator(
                                        strokeWidth: 2,
                                      ),
                                    )
                                  : Icon(
                                      widget.isSetupMode
                                          ? (_setupEntryMode ==
                                                  _SetupEntryMode.createFresh
                                              ? Icons.lock_outline_rounded
                                              : Icons.file_download_outlined)
                                          : Icons.lock_open_rounded,
                                    ),
                              label: Text(
                                widget.isSetupMode
                                    ? switch (_setupEntryMode) {
                                        _SetupEntryMode.createFresh => '创建加密保险库',
                                        _SetupEntryMode.importSic =>
                                          '创建并导入 SafeInCloud',
                                        _SetupEntryMode.importOther =>
                                          '创建并从其他软件还原',
                                      }
                                    : '解锁保险库',
                              ),
                            ),
                          if (!widget.isSetupMode) ...[
                            const SizedBox(height: 8),
                            TextButton(
                              onPressed: _showRecoveryDialog,
                              child: const Text('忘记主密码？使用恢复码重置'),
                            ),
                          ],
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),
                  Text(
                    'Argon2id + HKDF + XChaCha20-Poly1305\n本地端到端加密，主密码绝不上传',
                    textAlign: TextAlign.center,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
