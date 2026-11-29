import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/security/android_security_service.dart';
import '../../core/state/vault_providers.dart';

class PasskeySettingsScreen extends ConsumerStatefulWidget {
  const PasskeySettingsScreen({super.key, required this.security});

  final AndroidSecurityService security;

  @override
  ConsumerState<PasskeySettingsScreen> createState() =>
      _PasskeySettingsScreenState();
}

class _PasskeySettingsScreenState extends ConsumerState<PasskeySettingsScreen>
    with WidgetsBindingObserver {
  late Future<List<({String id, String rpId, String username, bool syncable})>?>
      _entries;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _entries = _reconcileAndList();
  }

  Future<List<({String id, String rpId, String username, bool syncable})>?>
  _reconcileAndList() async {
    await ref.read(vaultSessionProvider.notifier).reconcilePasskeysWithDevice();
    return widget.security.listDevicePasskeys();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed && !_busy) {
      setState(() => _entries = _reconcileAndList());
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  void _showMessage(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(message)),
    );
  }

  void _showError(Object error) {
    _showMessage(
      error is PlatformException
          ? error.message ?? '无法访问通行密钥'
          : '无法访问通行密钥',
    );
  }

  Future<void> _openSystemSettings() async {
    try {
      await widget.security.openPasskeyProviderSettings();
    } catch (error) {
      _showError(error);
    }
  }

  Future<void> _syncNow() async {
    setState(() => _busy = true);
    try {
      final count = await ref
          .read(vaultSessionProvider.notifier)
          .reconcilePasskeysWithDevice();
      if (mounted) {
        setState(() => _entries = widget.security.listDevicePasskeys());
        _showMessage('已同步 $count 把保险库通行密钥到本机系统');
      }
    } catch (error) {
      _showError(error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _delete(
    ({String id, String rpId, String username, bool syncable}) entry,
  ) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(entry.syncable ? '删除可同步通行密钥？' : '删除本机通行密钥？'),
        content: Text(
          entry.syncable
              ? '删除后，此通行密钥会同时从本机和加密保险库移除（同步后其他设备也将移除），无法再用它登录 ${entry.rpId}。请确认你还能通过其他方式登录。'
              : '删除后，此设备将无法再用这把通行密钥登录 ${entry.rpId}。请确认你还能通过其他方式登录。',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('删除'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    setState(() => _busy = true);
    try {
      await ref.read(vaultSessionProvider.notifier).deletePasskey(entry.id);
      if (mounted) {
        setState(() => _entries = widget.security.listDevicePasskeys());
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
    final vaultPasskeyCount = ref.watch(vaultSessionProvider).items
        .where((i) => !i.isDeleted)
        .fold<int>(0, (sum, i) => sum + i.payload.passkeys.length);

    return Scaffold(
      appBar: AppBar(title: const Text('通行密钥 (Passkey)')),
      body: FutureBuilder(
        future: _entries,
        builder: (context, snapshot) {
          if (snapshot.connectionState != ConnectionState.done) {
            return const Center(child: CircularProgressIndicator());
          }
          if (snapshot.hasError) {
            return Center(
              child: TextButton(
                onPressed: () => setState(
                  () => _entries = _reconcileAndList(),
                ),
                child: const Text('无法读取通行密钥，点此重试'),
              ),
            );
          }
          final entries = snapshot.data;
          if (entries == null) {
            return ListView(
              padding: const EdgeInsets.all(16),
              children: [
                Text(
                  '保险库当前已加密保存 $vaultPasskeyCount 把可同步通行密钥。系统级通行密钥提供程序需要 Android 14 或更新版本。',
                ),
              ],
            );
          }
          return ListView(
            padding: const EdgeInsets.all(16),
            children: [
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(14),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '端到端加密 · 换机可用',
                        style: theme.textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        '新创建的通行密钥会加密保存在保险库中，随云同步或加密备份自动迁移到新设备；每次登录仍需本机生物识别或锁屏验证。当前保险库已收录 $vaultPasskeyCount 把可同步通行密钥。',
                        style: theme.textTheme.bodySmall,
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 12),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  FilledButton.tonalIcon(
                    onPressed: _busy ? null : _openSystemSettings,
                    icon: const Icon(Icons.key_rounded, size: 18),
                    label: const Text('在系统中启用 SafeCode'),
                  ),
                  OutlinedButton.icon(
                    onPressed: _busy ? null : _syncNow,
                    icon: const Icon(Icons.sync_rounded, size: 18),
                    label: const Text('立即同步到本机'),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              if (entries.isEmpty)
                const ListTile(
                  title: Text('在支持通行密钥的网站或应用中创建后，会自动保存到这里并随保险库同步。'),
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
                    '${entry.username} · ${entry.syncable ? '已随保险库同步' : '仅本机'}',
                  ),
                  trailing: IconButton(
                    tooltip: '删除通行密钥',
                    icon: const Icon(Icons.delete_outline_rounded),
                    onPressed: _busy ? null : () => _delete(entry),
                  ),
                ),
            ],
          );
        },
      ),
    );
  }
}
