import 'package:flutter/material.dart';

import '../../core/l10n/app_strings.dart';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/security/android_security_service.dart';
import '../../core/state/vault_providers.dart';

typedef _PasskeyEntry = ({
  String id,
  String rpId,
  String username,
  bool syncable,
});

class PasskeySettingsScreen extends ConsumerStatefulWidget {
  const PasskeySettingsScreen({super.key, required this.security});

  final AndroidSecurityService security;

  @override
  ConsumerState<PasskeySettingsScreen> createState() =>
      _PasskeySettingsScreenState();
}

class _PasskeySettingsScreenState extends ConsumerState<PasskeySettingsScreen>
    with WidgetsBindingObserver {
  late Future<AsyncValue<List<_PasskeyEntry>?>> _entries;
  late Future<AsyncValue<String?>> _providerStatus;
  bool _busy = false;
  bool _openingSettings = false;
  bool _settingsSearchNeeded = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _providerStatus = AsyncValue.guard(
      widget.security.getPasskeyProviderStatus,
    );
    _entries = _loadEntries();
  }

  Future<AsyncValue<List<_PasskeyEntry>?>> _loadEntries({
    bool reconcile = true,
  }) => AsyncValue.guard(() async {
    if (reconcile) {
      await ref
          .read(vaultSessionProvider.notifier)
          .reconcilePasskeysWithDevice();
    }
    return widget.security.listDevicePasskeys();
  });

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      setState(() {
        _providerStatus = AsyncValue.guard(
          widget.security.getPasskeyProviderStatus,
        );
        if (!_busy) _entries = _loadEntries();
      });
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  void _showMessage(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(context)
        .showSnackBar(SnackBar(content: Text(message)));
  }

  void _showError(Object error) {
    _showMessage(
      error is PlatformException
          ? error.message ?? ui(context, "无法访问通行密钥")
          : ui(context, "无法访问通行密钥"),
    );
  }

  Future<void> _openSystemSettings() async {
    setState(() => _openingSettings = true);
    try {
      final entry = await widget.security.openPasskeyProviderSettings();
      if (mounted) setState(() => _settingsSearchNeeded = entry == 'settings');
    } catch (error) {
      _showError(error);
    } finally {
      if (mounted) setState(() => _openingSettings = false);
    }
  }

  Future<void> _syncNow() async {
    setState(() => _busy = true);
    try {
      final count = await ref
          .read(vaultSessionProvider.notifier)
          .reconcilePasskeysWithDevice();
      if (mounted) {
        setState(() => _entries = _loadEntries(reconcile: false));
        _showMessage(ui(context, "已同步 {0} 把保险库通行密钥到本机系统", [count]));
      }
    } catch (error) {
      _showError(error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _delete(_PasskeyEntry entry) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(
          entry.syncable ? ui(context, "删除可同步通行密钥？") : ui(context, "删除本机通行密钥？"),
        ),
        content: Text(
          entry.syncable
              ? ui(
                  context,
                  "删除后，此通行密钥会同时从本机和加密保险库移除（同步后其他设备也将移除），无法再用它登录 {0}。请确认你还能通过其他方式登录。",
                  [entry.rpId],
                )
              : ui(context, "删除后，此设备将无法再用这把通行密钥登录 {0}。请确认你还能通过其他方式登录。", [
                  entry.rpId,
                ]),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: Text(ui(context, "取消")),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: Text(ui(context, "删除")),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    setState(() => _busy = true);
    try {
      await ref.read(vaultSessionProvider.notifier).deletePasskey(entry.id);
      if (mounted) {
        setState(() => _entries = _loadEntries(reconcile: false));
      }
    } catch (error) {
      _showError(error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final vaultPasskeyCount = ref
        .watch(vaultSessionProvider)
        .items
        .where((i) => !i.isDeleted)
        .fold<int>(0, (sum, i) => sum + i.payload.passkeys.length);

    return Scaffold(
      appBar: AppBar(title: Text(ui(context, "通行密钥 (Passkey)"))),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          FutureBuilder(
            future: _providerStatus,
            builder: (context, snapshot) {
              final status = snapshot.data?.valueOrNull;
              return Card(
                child: Padding(
                  padding: const EdgeInsets.all(14),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        ui(context, "系统通行密钥提供程序"),
                        style: theme.textTheme.titleSmall,
                      ),
                      const SizedBox(height: 6),
                      Text(switch (status) {
                        'enabled' => ui(context, "系统已启用 SafeCode。"),
                        'disabled' => ui(
                          context,
                          "系统尚未启用 SafeCode。请去系统设置选择 SafeCode。",
                        ),
                        'unsupported' => ui(
                          context,
                          "系统通行密钥提供程序需要 Android 14 或更新版本。",
                        ),
                        'unavailable' => ui(
                          context,
                          "系统未能识别此设备上的 SafeCode 通行密钥服务。",
                        ),
                        _
                            when snapshot.connectionState !=
                                ConnectionState.done =>
                          ui(context, "正在读取系统状态…"),
                        _ => ui(context, "系统暂未提供通行密钥启用状态，请在系统设置中确认。"),
                      }),
                      if (status != 'unsupported') ...[
                        if (_settingsSearchNeeded)
                          Text(
                            ui(context, "在系统设置中搜索「通行密钥」或「自动填充」，然后选择 SafeCode。"),
                          ),
                        const SizedBox(height: 8),
                        FilledButton.tonalIcon(
                          onPressed: _openingSettings
                              ? null
                              : _openSystemSettings,
                          icon: const Icon(Icons.key_rounded, size: 18),
                          label: Text(switch (status) {
                            'enabled' => ui(context, "管理系统通行密钥设置"),
                            'disabled' => ui(context, "在系统中启用 SafeCode"),
                            _ => ui(context, "打开系统通行密钥设置"),
                          }),
                        ),
                      ],
                    ],
                  ),
                ),
              );
            },
          ),
          const SizedBox(height: 12),
          Text(ui(context, "保险库已加密保存 {0} 把可同步通行密钥。", [vaultPasskeyCount])),
          FutureBuilder(
            future: _entries,
            builder: (context, snapshot) {
              if (snapshot.connectionState != ConnectionState.done) {
                return const Center(child: CircularProgressIndicator());
              }
              final result = snapshot.data;
              if (result?.hasError == true) {
                return TextButton(
                  onPressed: () => setState(() => _entries = _loadEntries()),
                  child: Text(ui(context, "无法读取通行密钥，点此重试")),
                );
              }
              final entries = result?.valueOrNull;
              if (entries == null) return const SizedBox.shrink();
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const SizedBox(height: 12),
                  Text(ui(context, "新创建的密钥随加密保险库同步。登录仍需要本机生物识别或锁屏验证。")),
                  const SizedBox(height: 8),
                  OutlinedButton.icon(
                    onPressed: _busy ? null : _syncNow,
                    icon: const Icon(Icons.sync_rounded, size: 18),
                    label: Text(ui(context, "立即同步到本机")),
                  ),
                  if (entries.isEmpty)
                    ListTile(
                      title: Text(ui(context, "在支持通行密钥的网站或应用中创建后，密钥会显示在这里。")),
                    ),
                  for (final entry in entries)
                    ListTile(
                      leading: Icon(
                        entry.syncable
                            ? Icons.cloud_done_rounded
                            : Icons.phone_android_rounded,
                      ),
                      title: Text(entry.rpId),
                      subtitle: Text(
                        '${entry.username} · ${entry.syncable ? ui(context, "已随保险库同步") : ui(context, "仅本机")}',
                      ),
                      trailing: IconButton(
                        tooltip: ui(context, "删除通行密钥"),
                        icon: const Icon(Icons.delete_outline_rounded),
                        onPressed: _busy ? null : () => _delete(entry),
                      ),
                    ),
                ],
              );
            },
          ),
        ],
      ),
    );
  }
}
