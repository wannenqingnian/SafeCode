import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:uuid/uuid.dart';

import '../../core/state/vault_providers.dart';
import '../../core/sync/cloud_oauth_service.dart';
import '../../core/sync/sync_client.dart';

/// 多云端零知识同步页面：支持 WebDAV 以及 Google Drive / OneDrive / Dropbox 一键 OAuth PKCE 登录
class SyncDevicesScreen extends ConsumerStatefulWidget {
  const SyncDevicesScreen({
    super.key,
    this.isRestoreFlow = false,
  });

  final bool isRestoreFlow;

  @override
  ConsumerState<SyncDevicesScreen> createState() => _SyncDevicesScreenState();
}

class _SyncDevicesScreenState extends ConsumerState<SyncDevicesScreen> {
  static const _uuid = Uuid();

  late CloudSyncProvider _provider;
  late final TextEditingController _urlCtrl;
  late final TextEditingController _pathCtrl;
  late final TextEditingController _userCtrl;
  late final TextEditingController _passCtrl;
  late final TextEditingController _clientIdCtrl;
  late final TextEditingController _tokenCtrl;
  bool _allowLanHttp = false;
  bool _wifiOnlyAutoSync = true;
  bool _busy = false;
  String? _statusMsg;
  bool _isError = false;

  @override
  void initState() {
    super.initState();
    final cfg = ref.read(appThemeProvider).syncConfig;
    _provider = cfg.provider;
    _urlCtrl = TextEditingController(text: cfg.serverUrl);
    _pathCtrl = TextEditingController(text: cfg.remotePath);
    _userCtrl = TextEditingController(text: cfg.username);
    _passCtrl = TextEditingController(text: cfg.password);
    _clientIdCtrl = TextEditingController(text: cfg.oauthClientId);
    _tokenCtrl = TextEditingController(text: cfg.accessToken);
    _allowLanHttp = cfg.allowInsecureLanHttp;
    _wifiOnlyAutoSync = cfg.wifiOnlyAutoSync;
  }

  @override
  void dispose() {
    _urlCtrl.dispose();
    _pathCtrl.dispose();
    _userCtrl.dispose();
    _passCtrl.dispose();
    _clientIdCtrl.dispose();
    _tokenCtrl.dispose();
    super.dispose();
  }

  SyncConfig _buildCurrentConfig({
    String? accessTokenOverride,
    String? refreshTokenOverride,
    DateTime? expiresAtOverride,
  }) {
    final prev = ref.read(appThemeProvider).syncConfig;
    return prev.copyWith(
      provider: _provider,
      serverUrl: _urlCtrl.text.trim(),
      remotePath: _pathCtrl.text.trim().isEmpty
          ? '/SafeCode/safecode_vault.scsync'
          : _pathCtrl.text.trim(),
      username: _userCtrl.text.trim(),
      password: _passCtrl.text,
      oauthClientId: _clientIdCtrl.text.trim(),
      accessToken: accessTokenOverride ?? _tokenCtrl.text.trim(),
      refreshToken: refreshTokenOverride ?? prev.refreshToken,
      tokenExpiresAt: expiresAtOverride ?? prev.tokenExpiresAt,
      allowInsecureLanHttp: _allowLanHttp,
      wifiOnlyAutoSync: _wifiOnlyAutoSync,
      deviceId: prev.deviceId.isEmpty ? _uuid.v4() : prev.deviceId,
    );
  }

  Future<void> _saveConfig() async {
    final cfg = _buildCurrentConfig();
    await ref.read(appThemeProvider.notifier).setSyncConfig(cfg);
    if (mounted) {
      setState(() {
        _isError = false;
        _statusMsg = _provider == CloudSyncProvider.none
            ? '已切换为本地离线模式'
            : '已保存 ${_provider.displayName} 同步配置';
      });
    }
  }

  Future<void> _openDeveloperOAuthDialog() async {
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text('${_provider.displayName} 开发者凭证配置'),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextField(
                controller: _clientIdCtrl,
                decoration: const InputDecoration(
                  labelText: 'OAuth Client ID',
                  hintText: '回调地址填写 http://127.0.0.1',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _pathCtrl,
                decoration: const InputDecoration(
                  labelText: '远端加密文件路径',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _tokenCtrl,
                maxLines: 2,
                decoration: const InputDecoration(
                  labelText: '或直接粘贴 Access Token（可选）',
                  border: OutlineInputBorder(),
                ),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () async {
              await _saveConfig();
              if (ctx.mounted) Navigator.of(ctx).pop();
              if (mounted) setState(() {});
            },
            child: const Text('保存'),
          ),
        ],
      ),
    );
  }

  Future<void> _signInOAuth() async {
    var clientId = CloudOAuthService.resolveClientId(_buildCurrentConfig());
    if (clientId.isEmpty) {
      await _openDeveloperOAuthDialog();
      clientId = CloudOAuthService.resolveClientId(_buildCurrentConfig());
      if (clientId.isEmpty) return;
    }

    setState(() {
      _busy = true;
      _statusMsg = '正在打开浏览器登录 ${_provider.displayName}，授权完成后会自动返回...';
      _isError = false;
    });

    try {
      final oauth = CloudOAuthService();
      final result = await oauth.signInWithLoopbackPkce(
        provider: _provider,
        clientId: clientId,
        openBrowser: (url) =>
            ref.read(androidSecurityProvider).openExternalUrl(url),
      );
      _tokenCtrl.text = result.accessToken;
      final updated = _buildCurrentConfig(
        accessTokenOverride: result.accessToken,
        refreshTokenOverride: result.refreshToken,
        expiresAtOverride: result.expiresAt,
      );
      await ref.read(appThemeProvider.notifier).setSyncConfig(updated);
      if (mounted) {
        setState(() {
          _busy = false;
          _isError = false;
          _statusMsg = '${_provider.displayName} 登录成功，已自动获取并保存同步凭证';
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _isError = true;
          _statusMsg = '登录失败：$e';
        });
      }
    }
  }

  Future<void> _signOutOAuth() async {
    _tokenCtrl.clear();
    final updated = _buildCurrentConfig(
      accessTokenOverride: '',
      refreshTokenOverride: '',
    );
    await ref.read(appThemeProvider.notifier).setSyncConfig(updated);
    if (mounted) {
      setState(() {
        _isError = false;
        _statusMsg = '已退出 ${_provider.displayName} 登录';
      });
    }
  }

  Future<void> _testConnection() async {
    final cfg = _buildCurrentConfig();
    await ref.read(appThemeProvider.notifier).setSyncConfig(cfg);
    setState(() {
      _busy = true;
      _statusMsg = null;
      _isError = false;
    });
    try {
      await ref.read(cloudSyncEngineProvider).testConnection(cfg);
      if (mounted) {
        setState(() {
          _busy = false;
          _isError = false;
          _statusMsg = '连接成功：${cfg.provider.displayName} 可正常读写';
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _isError = true;
          _statusMsg = '连接失败：$e';
        });
      }
    }
  }

  Future<void> _syncNow() async {
    final cfg = _buildCurrentConfig();
    await ref.read(appThemeProvider.notifier).setSyncConfig(cfg);
    setState(() {
      _busy = true;
      _statusMsg = null;
      _isError = false;
    });
    try {
      final report = await ref.read(cloudSyncEngineProvider).syncNow(cfg);
      await ref.read(appThemeProvider.notifier).setSyncConfig(
            cfg.copyWith(
              highestSeenRevision: report.newVaultRevision,
              lastSyncAt: report.syncedAt,
            ),
          );
      ref.read(vaultSessionProvider.notifier).refreshAll();
      if (mounted) {
        final parts = <String>[
          '同步完成 (Rev ${report.newVaultRevision})',
          '同步时间 ${SyncConfig.formatSyncTime(report.syncedAt)}',
          '拉取新增 ${report.pulledNew}',
          '更新 ${report.pulledUpdated}',
          '上传 ${report.pushedCount}',
        ];
        if (report.conflictCopiesCreated > 0) {
          parts.add('保留冲突副本 ${report.conflictCopiesCreated}');
        }
        if (report.rollbackGuarded) {
          parts.add('已触发防旧版回滚保护');
        }
        setState(() {
          _busy = false;
          _isError = false;
          _statusMsg = parts.join(' · ');
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _isError = true;
          _statusMsg = '同步失败：$e';
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final cfg = ref.watch(appThemeProvider).syncConfig;
    final theme = Theme.of(context);
    final isOAuthProvider = _provider == CloudSyncProvider.googleDrive ||
        _provider == CloudSyncProvider.oneDrive ||
        _provider == CloudSyncProvider.dropbox;
    final hasToken = _tokenCtrl.text.trim().isNotEmpty;

    return Scaffold(
      appBar: AppBar(
        title: Text(widget.isRestoreFlow ? '从云端恢复' : '云端同步'),
        actions: [
          if (isOAuthProvider)
            IconButton(
              tooltip: '高级配置',
              icon: const Icon(Icons.settings_outlined),
              onPressed: _openDeveloperOAuthDialog,
            ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_busy) const LinearProgressIndicator(),
          if (widget.isRestoreFlow) ...[
            Card(
              elevation: 0,
              color: theme.colorScheme.primaryContainer.withValues(alpha: 0.45),
              child: Padding(
                padding: const EdgeInsets.all(12),
                child: Row(
                  children: [
                    Icon(
                      Icons.cloud_download_outlined,
                      color: theme.colorScheme.primary,
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        '请选择原设备使用的云端网盘并完成连接，点击下方「立即从云端恢复」即可自动拉取并解密所有数据。',
                        style: theme.textTheme.bodySmall,
                      ),
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 12),
          ],
          const SizedBox(height: 4),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              for (final p in CloudSyncProvider.values)
                ChoiceChip(
                  label: Text(p.displayName),
                  selected: _provider == p,
                  onSelected: (_) => setState(() => _provider = p),
                ),
            ],
          ),
          const SizedBox(height: 16),

          if (_provider == CloudSyncProvider.webdav) ...[
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: [
                ActionChip(
                  label: const Text('坚果云'),
                  onPressed: () => setState(() {
                    _urlCtrl.text = 'https://dav.jianguoyun.com/dav/';
                  }),
                ),
                ActionChip(
                  label: const Text('Nextcloud'),
                  onPressed: () => setState(() {
                    _urlCtrl.text = 'https://your-host/remote.php/dav/files/user/';
                  }),
                ),
                ActionChip(
                  label: const Text('群晖 NAS'),
                  onPressed: () => setState(() {
                    _urlCtrl.text = 'https://192.168.1.2:5006/';
                    _allowLanHttp = true;
                  }),
                ),
              ],
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _urlCtrl,
              keyboardType: TextInputType.url,
              decoration: const InputDecoration(
                labelText: 'WebDAV 服务器地址',
                hintText: 'https://dav.jianguoyun.com/dav/',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: _userCtrl,
              decoration: const InputDecoration(
                labelText: '账号 / 用户名',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: _passCtrl,
              obscureText: true,
              decoration: const InputDecoration(
                labelText: '应用密码',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: _pathCtrl,
              decoration: const InputDecoration(
                labelText: '远端加密文件路径',
                border: OutlineInputBorder(),
              ),
            ),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('允许局域网 HTTP (NAS)'),
              value: _allowLanHttp,
              onChanged: (v) => setState(() => _allowLanHttp = v),
            ),
          ] else if (isOAuthProvider) ...[
            Card(
              elevation: 0,
              color: hasToken
                  ? theme.colorScheme.primaryContainer.withValues(alpha: 0.45)
                  : theme.colorScheme.surfaceContainerHighest,
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Row(
                      children: [
                        Icon(
                          hasToken
                              ? Icons.cloud_done_rounded
                              : Icons.account_circle_outlined,
                          size: 28,
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          child: Text(
                            hasToken
                                ? '已登录 ${_provider.displayName}'
                                : '登录 ${_provider.displayName} 账号',
                            style: theme.textTheme.titleMedium?.copyWith(
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 14),
                    if (hasToken)
                      OutlinedButton.icon(
                        onPressed: _busy ? null : _signOutOAuth,
                        icon: const Icon(Icons.logout_rounded, size: 18),
                        label: const Text('退出当前账号'),
                      )
                    else
                      FilledButton.icon(
                        onPressed: _busy ? null : _signInOAuth,
                        icon: const Icon(Icons.login_rounded, size: 18),
                        label: Text('登录 ${_provider.displayName}'),
                      ),
                  ],
                ),
              ),
            ),
          ],

          if (_provider != CloudSyncProvider.none)
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('仅通过 Wi-Fi 自动同步'),
              value: _wifiOnlyAutoSync,
              onChanged: (v) => setState(() => _wifiOnlyAutoSync = v),
            ),

          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: OutlinedButton(
                  onPressed: _busy
                      ? null
                      : (_provider == CloudSyncProvider.none
                          ? _saveConfig
                          : _testConnection),
                  child: Text(
                    _provider == CloudSyncProvider.none ? '保存离线模式' : '测试连接',
                  ),
                ),
              ),
              if (_provider != CloudSyncProvider.none) ...[
                const SizedBox(width: 12),
                Expanded(
                  child: FilledButton.icon(
                    onPressed: _busy ? null : _syncNow,
                    icon: Icon(
                      widget.isRestoreFlow
                          ? Icons.cloud_download_outlined
                          : Icons.sync_rounded,
                      size: 18,
                    ),
                    label: Text(
                      widget.isRestoreFlow ? '立即从云端恢复' : '立即双向同步',
                    ),
                  ),
                ),
              ],
            ],
          ),

          if (cfg.lastSyncAt != null || _provider != CloudSyncProvider.none) ...[
            const SizedBox(height: 12),
            Card(
              elevation: 0,
              color: theme.colorScheme.surfaceContainerLow,
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(12),
                side: BorderSide(color: theme.colorScheme.outlineVariant),
              ),
              child: ListTile(
                dense: true,
                leading: Icon(
                  cfg.lastSyncAt != null
                      ? Icons.cloud_done_rounded
                      : Icons.schedule_rounded,
                  color: cfg.lastSyncAt != null
                      ? theme.colorScheme.primary
                      : theme.colorScheme.onSurfaceVariant,
                ),
                title: const Text('最近一次同步时间'),
                subtitle: Text(
                  cfg.formattedLastSyncAt != null
                      ? '${cfg.formattedLastSyncAt}（Rev ${cfg.highestSeenRevision}）'
                      : '尚未同步',
                ),
              ),
            ),
          ],

          if (_statusMsg != null) ...[
            const SizedBox(height: 12),
            Card(
              elevation: 0,
              color: _isError
                  ? theme.colorScheme.errorContainer
                  : theme.colorScheme.secondaryContainer,
              child: Padding(
                padding: const EdgeInsets.all(12),
                child: Text(
                  _statusMsg!,
                  style: TextStyle(
                    color: _isError
                        ? theme.colorScheme.onErrorContainer
                        : theme.colorScheme.onSecondaryContainer,
                  ),
                ),
              ),
            ),
          ],

          const SizedBox(height: 16),
          Card(
            elevation: 0,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(12),
              side: BorderSide(color: theme.colorScheme.outlineVariant),
            ),
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      const Icon(Icons.verified_user_outlined, size: 18),
                      const SizedBox(width: 8),
                      Text(
                        '多设备防覆盖保护',
                        style: theme.textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  Text(
                    '• 端到端加密：上传前本地 XChaCha20-Poly1305 加密，云盘不可见明文。\n'
                    '• 逐条版本号合并：先拉取再按条目 Revision 与修改时间合并，旧设备不会覆盖新数据。\n'
                    '• 冲突自动留副本：两台设备离线同时改同一条目时，保留新版并自动保存冲突副本。\n'
                    '• ETag 并发锁：多设备同时上传触发 412 时自动重新拉取合并再提交。\n'
                    '• 当前版本：Rev ${cfg.highestSeenRevision}'
                    '${cfg.formattedLastSyncAt != null ? ' · 最近同步 ${cfg.formattedLastSyncAt}' : ''}',
                    style: theme.textTheme.bodySmall,
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}
