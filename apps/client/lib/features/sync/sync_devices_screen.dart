import 'package:flutter/material.dart';

import '../../core/l10n/app_strings.dart';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:uuid/uuid.dart';

import '../../core/state/vault_providers.dart';
import '../../core/sync/cloud_oauth_service.dart';
import '../../core/sync/cloud_sync_engine.dart';
import '../../core/sync/sync_client.dart';
import '../../core/theme/liquid_glass.dart';

/// 多云端零知识同步与恢复页面：支持 WebDAV 以及 Google Drive / OneDrive / Dropbox 一键 OAuth PKCE 登录
class SyncDevicesScreen extends ConsumerStatefulWidget {
  const SyncDevicesScreen({super.key, this.isRestoreFlow = false});

  final bool isRestoreFlow;

  static Route<void> route(BuildContext context, {bool isRestoreFlow = false}) =>
      LiquidGlassTheme.glassPageRoute(
        context,
        (_) => SyncDevicesScreen(isRestoreFlow: isRestoreFlow),
      );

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
  bool _autoSyncEnabled = true;
  bool _syncOnStartup = true;
  bool _syncOnChange = true;
  bool _syncOnResume = true;
  int _syncIntervalMinutes = 0;
  bool _obscureWebdavPass = true;
  bool _busy = false;
  bool _restoreSucceeded = false;
  String? _statusMsg;
  bool _isError = false;
  CloudSyncFailureKind? _lastFailureKind;

  @override
  void initState() {
    super.initState();
    final cfg = ref.read(appThemeProvider).syncConfig;
    // 从云端恢复流程默认选中 WebDAV（避免新安装时默认停留在“本地离线”无从下手）
    _provider = widget.isRestoreFlow && cfg.provider == CloudSyncProvider.none
        ? CloudSyncProvider.webdav
        : cfg.provider;
    _urlCtrl = TextEditingController(text: cfg.serverUrl);
    _pathCtrl = TextEditingController(text: cfg.remotePath);
    _userCtrl = TextEditingController(text: cfg.username);
    _passCtrl = TextEditingController(text: cfg.password);
    _clientIdCtrl = TextEditingController(text: cfg.oauthClientId);
    _tokenCtrl = TextEditingController(text: cfg.accessToken);
    _allowLanHttp = cfg.allowInsecureLanHttp;
    _wifiOnlyAutoSync = cfg.wifiOnlyAutoSync;
    _autoSyncEnabled = cfg.autoSyncEnabled;
    _syncOnStartup = cfg.autoSyncOnStartup;
    _syncOnChange = cfg.autoSyncOnChange;
    _syncOnResume = cfg.autoSyncOnResume;
    _syncIntervalMinutes = cfg.autoSyncIntervalMinutes;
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
      autoSyncEnabled: _autoSyncEnabled,
      autoSyncOnStartup: _syncOnStartup,
      autoSyncOnChange: _syncOnChange,
      autoSyncOnResume: _syncOnResume,
      autoSyncIntervalMinutes: _syncIntervalMinutes,
      deviceId: prev.deviceId.isEmpty ? _uuid.v4() : prev.deviceId,
    );
  }

  Future<void> _saveConfig() async {
    final cfg = _buildCurrentConfig();
    try {
      await ref.read(appThemeProvider.notifier).setSyncConfig(cfg);
      if (mounted) {
        setState(() {
          _isError = false;
          _statusMsg = _provider == CloudSyncProvider.none
              ? ui(context, "已切换为本地离线模式")
              : ui(context, "已保存 {0} 同步配置", [
                  ui(context, _provider.displayName),
                ]);
        });
      }
    } catch (_) {
      if (mounted) {
        setState(() {
          _isError = true;
          _statusMsg = ui(context, "无法将同步配置保存到系统安全存储");
        });
      }
    }
  }

  Future<void> _updateAutoSync(VoidCallback update) async {
    setState(update);
    final draft = _buildCurrentConfig();
    try {
      await ref
          .read(appThemeProvider.notifier)
          .updateSyncConfig(
            (current) => current.copyWith(
              autoSyncEnabled: draft.autoSyncEnabled,
              autoSyncOnStartup: draft.autoSyncOnStartup,
              autoSyncOnChange: draft.autoSyncOnChange,
              autoSyncOnResume: draft.autoSyncOnResume,
              autoSyncIntervalMinutes: draft.autoSyncIntervalMinutes,
              wifiOnlyAutoSync: draft.wifiOnlyAutoSync,
            ),
          );
    } catch (_) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(ui(context, "无法保存自动同步设置"))));
      }
    }
  }

  Future<void> _openDeveloperOAuthDialog() async {
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(
          ui(ctx, "{0} 开发者凭证配置", [ui(context, _provider.displayName)]),
        ),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextField(
                controller: _clientIdCtrl,
                decoration: InputDecoration(
                  labelText: 'OAuth Client ID',
                  hintText: ui(ctx, "回调地址填写 http://127.0.0.1"),
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _pathCtrl,
                decoration: InputDecoration(
                  labelText: ui(ctx, "远端加密文件路径"),
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _tokenCtrl,
                maxLines: 2,
                decoration: InputDecoration(
                  labelText: ui(ctx, "或直接粘贴 Access Token（可选）"),
                  border: OutlineInputBorder(),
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
          FilledButton(
            onPressed: () async {
              await _saveConfig();
              if (ctx.mounted) Navigator.of(ctx).pop();
              if (mounted) setState(() {});
            },
            child: Text(ui(ctx, "保存")),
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
      _statusMsg = ui(context, "正在打开浏览器登录 {0}，授权完成后会自动返回...", [
        ui(context, _provider.displayName),
      ]);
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
          _statusMsg = ui(context, "{0} 登录成功，已自动获取并保存同步凭证", [
            ui(context, _provider.displayName),
          ]);
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _isError = true;
          _statusMsg = ui(context, "登录失败：{0}", [e]);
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
    try {
      await ref.read(appThemeProvider.notifier).setSyncConfig(updated);
      if (mounted) {
        setState(() {
          _isError = false;
          _statusMsg = ui(context, "已退出 {0} 登录", [
            ui(context, _provider.displayName),
          ]);
        });
      }
    } catch (_) {
      if (mounted) {
        setState(() {
          _isError = true;
          _statusMsg = ui(context, "无法清除系统安全存储中的旧同步凭据");
        });
      }
    }
  }

  Future<void> _testConnection() async {
    final cfg = _buildCurrentConfig();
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
          _statusMsg = ui(context, "连接成功：{0} 可正常读写", [
            cfg.provider.displayName,
          ]);
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _isError = true;
          _statusMsg = ui(context, "连接失败：{0}", [e]);
        });
      }
    }
  }

  Future<String?> _promptSyncMasterPassword({
    required String title,
    required String hint,
  }) async {
    final ctrl = TextEditingController();
    var obscure = true;
    final result = await showDialog<String>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setLocal) => AlertDialog(
          title: Text(title),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(hint, style: const TextStyle(height: 1.4)),
              const SizedBox(height: 14),
              TextField(
                controller: ctrl,
                obscureText: obscure,
                autofocus: true,
                onSubmitted: (_) => Navigator.of(ctx).pop(ctrl.text),
                decoration: InputDecoration(
                  labelText: ui(ctx, "SafeCode 主密码"),
                  border: const OutlineInputBorder(),
                  suffixIcon: IconButton(
                    icon: Icon(
                      obscure
                          ? Icons.visibility_rounded
                          : Icons.visibility_off_rounded,
                    ),
                    onPressed: () => setLocal(() => obscure = !obscure),
                  ),
                ),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: Text(ui(ctx, "取消")),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(ctrl.text),
              child: Text(ui(ctx, "确认继续")),
            ),
          ],
        ),
      ),
    );
    ctrl.dispose();
    if (result == null || result.isEmpty) return null;
    return result;
  }

  Future<void> _confirmOverwriteRemoteWithCurrentDevice() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        icon: Icon(
          Icons.cloud_upload_rounded,
          color: Theme.of(ctx).colorScheme.error,
          size: 30,
        ),
        title: Text(ui(ctx, "用当前设备覆盖云端备份")),
        content: Text(
          ui(
            ctx,
            "此操作会用当前设备里的全部密码条目，以全新「跨设备 V2 加密格式」覆盖云盘上的旧文件。\n\n覆盖完成后，其他设备（手机/电脑）只需使用同一主密码即可正常双向同步。\n\n确认要覆盖云端旧文件吗？",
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
            child: Text(ui(ctx, "确认覆盖云端")),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    await _syncNow(forceOverwriteRemote: true);
  }

  Future<void> _syncNow({
    String? masterPasswordOverride,
    String? previousCloudPassword,
    bool forceOverwriteRemote = false,
  }) async {
    final cfg = _buildCurrentConfig();
    await ref.read(appThemeProvider.notifier).setSyncConfig(cfg);
    setState(() {
      _busy = true;
      _statusMsg = null;
      _isError = false;
      _lastFailureKind = null;
    });
    try {
      await ref.read(appThemeProvider.notifier).setSyncConfig(cfg);
      final report = await ref
          .read(cloudSyncEngineProvider)
          .syncNow(
            cfg,
            masterPasswordOverride: masterPasswordOverride,
            previousCloudPassword: previousCloudPassword,
            forceOverwriteRemote: forceOverwriteRemote,
          );
      await ref.read(appThemeProvider.notifier).recordSyncResult(cfg, report);
      ref.read(vaultSessionProvider.notifier).refreshAll();
      if (mounted) {
        final parts = <String>[
          forceOverwriteRemote
              ? ui(context, "已用当前设备重建云端备份 (Rev {0})", [report.newVaultRevision])
              : (widget.isRestoreFlow
                    ? ui(context, "恢复完成 (Rev {0})", [report.newVaultRevision])
                    : ui(context, "同步完成 (Rev {0})", [report.newVaultRevision])),
          ui(context, "同步时间 {0}", [SyncConfig.formatSyncTime(report.syncedAt)]),
          ui(context, "拉取新增 {0}", [report.pulledNew]),
          ui(context, "更新 {0}", [report.pulledUpdated]),
          ui(context, "上传 {0}", [report.pushedCount]),
        ];
        if (report.conflictCopiesCreated > 0) {
          parts.add(ui(context, "保留冲突副本 {0}", [report.conflictCopiesCreated]));
        }
        if (report.upgradedFromLegacyV1 && !forceOverwriteRemote) {
          parts.add(ui(context, "已自动升级为跨设备加密格式"));
        }
        if (report.legacyV1NeedsMasterPasswordUpgrade) {
          parts.add(ui(context, "提示：云端仍为旧版单设备格式，请点击同步并输入主密码升级"));
        }
        if (report.rollbackGuarded) {
          parts.add(ui(context, "已触发防旧版回滚保护"));
        }
        setState(() {
          _busy = false;
          _isError = false;
          _lastFailureKind = null;
          _restoreSucceeded = widget.isRestoreFlow;
          _statusMsg = parts.join(' · ');
        });
      }
    } on CloudSyncDecryptException catch (e) {
      if (!mounted) return;
      if (e.kind == CloudSyncFailureKind.previousCloudPasswordRequired &&
          previousCloudPassword == null) {
        setState(() => _busy = false);
        final old = await _promptSyncMasterPassword(
          title: ui(context, "更新云端加密"),
          hint: e.message,
        );
        if (old != null && mounted) {
          await _syncNow(
            masterPasswordOverride: masterPasswordOverride,
            previousCloudPassword: old,
          );
          return;
        }
        if (!mounted) return;
      }
      if (e.kind == CloudSyncFailureKind.needMasterPasswordForUpload ||
          e.kind == CloudSyncFailureKind.needMasterPasswordForDecrypt) {
        setState(() => _busy = false);
        final pwd = await _promptSyncMasterPassword(
          title: ui(context, "请输入主密码以完成跨设备同步"),
          hint: e.message,
        );
        if (pwd != null && mounted) {
          await _syncNow(
            masterPasswordOverride: pwd,
            previousCloudPassword: previousCloudPassword,
            forceOverwriteRemote: forceOverwriteRemote,
          );
        } else if (mounted) {
          setState(() {
            _isError = true;
            _lastFailureKind = e.kind;
            _statusMsg = e.message;
          });
        }
        return;
      }
      setState(() {
        _busy = false;
        _isError = true;
        _lastFailureKind = e.kind;
        _statusMsg = ui(context, "{0}失败：{1}", [
          widget.isRestoreFlow ? ui(context, "恢复") : ui(context, "同步"),
          e.message,
        ]);
      });
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _isError = true;
          _lastFailureKind = null;
          _statusMsg = ui(context, "{0}失败：{1}", [
            widget.isRestoreFlow ? ui(context, "恢复") : ui(context, "同步"),
            e,
          ]);
        });
      }
    }
  }

  IconData _providerIcon(CloudSyncProvider p) {
    return switch (p) {
      CloudSyncProvider.none => Icons.cloud_off_rounded,
      CloudSyncProvider.webdav => Icons.dns_rounded,
      CloudSyncProvider.googleDrive => Icons.add_to_drive_rounded,
      CloudSyncProvider.oneDrive => Icons.cloud_queue_rounded,
      CloudSyncProvider.dropbox => Icons.inventory_2_outlined,
    };
  }

  @override
  Widget build(BuildContext context) {
    final cfg = ref.watch(appThemeProvider.select((state) => state.syncConfig));
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final isOAuthProvider =
        _provider == CloudSyncProvider.googleDrive ||
        _provider == CloudSyncProvider.oneDrive ||
        _provider == CloudSyncProvider.dropbox;
    final hasToken = _tokenCtrl.text.trim().isNotEmpty;
    final providers = widget.isRestoreFlow
        ? CloudSyncProvider.values
              .where((p) => p != CloudSyncProvider.none)
              .toList()
        : CloudSyncProvider.values;

    return Scaffold(
      appBar: AppBar(
        title: Text(
          widget.isRestoreFlow ? ui(context, "从云端恢复") : ui(context, "云端同步"),
        ),
        actions: [
          if (isOAuthProvider)
            IconButton(
              tooltip: ui(context, "高级配置"),
              icon: const Icon(Icons.settings_outlined),
              onPressed: _openDeveloperOAuthDialog,
            ),
        ],
      ),
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 620),
            child: ListView(
              padding: const EdgeInsets.fromLTRB(16, 12, 16, 28),
              children: [
                if (_busy) ...[
                  const ClipRRect(
                    borderRadius: BorderRadius.all(Radius.circular(4)),
                    child: LinearProgressIndicator(),
                  ),
                  const SizedBox(height: 12),
                ],

                if (widget.isRestoreFlow) ...[
                  Container(
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(
                      color: scheme.primaryContainer.withValues(alpha: 0.42),
                      borderRadius: BorderRadius.circular(18),
                      border: Border.all(
                        color: scheme.primary.withValues(alpha: 0.25),
                      ),
                    ),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Container(
                          width: 40,
                          height: 40,
                          decoration: BoxDecoration(
                            color: scheme.primary.withValues(alpha: 0.14),
                            borderRadius: BorderRadius.circular(12),
                          ),
                          child: Icon(
                            Icons.cloud_download_rounded,
                            color: scheme.primary,
                            size: 22,
                          ),
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                ui(context, "连接原设备云端网盘"),
                                style: theme.textTheme.titleSmall?.copyWith(
                                  fontWeight: FontWeight.w700,
                                ),
                              ),
                              const SizedBox(height: 4),
                              Text(
                                ui(
                                  context,
                                  "选择您之前同步所用的云盘并填写连接信息，点击下方「立即从云端恢复」即可自动拉取并解密全部条目。",
                                ),
                                style: theme.textTheme.bodySmall?.copyWith(
                                  color: scheme.onSurfaceVariant,
                                  height: 1.45,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 16),
                ],

                Padding(
                  padding: const EdgeInsets.only(left: 4, bottom: 8),
                  child: Text(
                    ui(context, "选择云端存储"),
                    style: theme.textTheme.labelLarge?.copyWith(
                      fontWeight: FontWeight.w600,
                      color: scheme.onSurfaceVariant,
                    ),
                  ),
                ),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    for (final p in providers)
                      ChoiceChip(
                        avatar: Icon(
                          _providerIcon(p),
                          size: 18,
                          color: _provider == p
                              ? scheme.onSecondaryContainer
                              : scheme.onSurfaceVariant,
                        ),
                        label: Text(ui(context, p.displayName)),
                        selected: _provider == p,
                        onSelected: (_) => setState(() => _provider = p),
                      ),
                  ],
                ),
                const SizedBox(height: 16),

                if (_provider == CloudSyncProvider.webdav) ...[
                  Card(
                    elevation: 0,
                    child: Padding(
                      padding: const EdgeInsets.all(16),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          Text(
                            ui(context, "快捷填充服务器地址"),
                            style: theme.textTheme.labelMedium?.copyWith(
                              color: scheme.onSurfaceVariant,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          const SizedBox(height: 8),
                          Wrap(
                            spacing: 8,
                            runSpacing: 8,
                            children: [
                              ActionChip(
                                label: Text(ui(context, "坚果云")),
                                onPressed: () => setState(() {
                                  _urlCtrl.text =
                                      'https://dav.jianguoyun.com/dav/';
                                }),
                              ),
                              ActionChip(
                                label: const Text('Nextcloud'),
                                onPressed: () => setState(() {
                                  _urlCtrl.text = 'https://your-host/remote.php/dav/files/user/';
                                }),
                              ),
                              ActionChip(
                                label: Text(ui(context, "群晖 NAS")),
                                onPressed: () => setState(() {
                                  _urlCtrl.text = 'https://192.168.1.2:5006/';
                                  _allowLanHttp = true;
                                }),
                              ),
                            ],
                          ),
                          const SizedBox(height: 16),
                          TextField(
                            controller: _urlCtrl,
                            keyboardType: TextInputType.url,
                            decoration: InputDecoration(
                              labelText: ui(context, "WebDAV 服务器地址"),
                              hintText: 'https://dav.jianguoyun.com/dav/',
                              border: OutlineInputBorder(),
                            ),
                          ),
                          const SizedBox(height: 14),
                          TextField(
                            controller: _userCtrl,
                            decoration: InputDecoration(
                              labelText: ui(context, "账号 / 用户名"),
                              border: OutlineInputBorder(),
                            ),
                          ),
                          const SizedBox(height: 14),
                          TextField(
                            controller: _passCtrl,
                            obscureText: _obscureWebdavPass,
                            decoration: InputDecoration(
                              labelText: ui(context, "应用密码"),
                              border: const OutlineInputBorder(),
                              suffixIcon: IconButton(
                                icon: Icon(
                                  _obscureWebdavPass
                                      ? Icons.visibility_rounded
                                      : Icons.visibility_off_rounded,
                                ),
                                onPressed: () => setState(
                                  () =>
                                      _obscureWebdavPass = !_obscureWebdavPass,
                                ),
                              ),
                            ),
                          ),
                          const SizedBox(height: 14),
                          TextField(
                            controller: _pathCtrl,
                            decoration: InputDecoration(
                              labelText: ui(context, "远端加密文件路径"),
                              border: OutlineInputBorder(),
                            ),
                          ),
                          const SizedBox(height: 4),
                          SwitchListTile(
                            contentPadding: EdgeInsets.zero,
                            title: Text(ui(context, "允许局域网 HTTP (NAS)")),
                            value: _allowLanHttp,
                            onChanged: (v) => setState(() => _allowLanHttp = v),
                          ),
                        ],
                      ),
                    ),
                  ),
                ] else if (isOAuthProvider) ...[
                  Card(
                    elevation: 0,
                    color: hasToken
                        ? scheme.primaryContainer.withValues(alpha: 0.45)
                        : null,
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
                                color: hasToken
                                    ? scheme.primary
                                    : scheme.onSurfaceVariant,
                              ),
                              const SizedBox(width: 12),
                              Expanded(
                                child: Text(
                                  hasToken
                                      ? ui(context, "已登录 {0}", [
                                          ui(context, _provider.displayName),
                                        ])
                                      : ui(context, "登录 {0} 账号", [
                                          ui(context, _provider.displayName),
                                        ]),
                                  style: theme.textTheme.titleMedium?.copyWith(
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 14),
                          SizedBox(
                            height: 44,
                            child: hasToken
                                ? OutlinedButton.icon(
                                    onPressed: _busy ? null : _signOutOAuth,
                                    icon: const Icon(
                                      Icons.logout_rounded,
                                      size: 18,
                                    ),
                                    label: Text(ui(context, "退出当前账号")),
                                  )
                                : FilledButton.tonalIcon(
                                    onPressed: _busy ? null : _signInOAuth,
                                    icon: const Icon(
                                      Icons.login_rounded,
                                      size: 18,
                                    ),
                                    label: Text(
                                      ui(context, "登录 {0}", [
                                        ui(context, _provider.displayName),
                                      ]),
                                    ),
                                  ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ],

                if (_provider != CloudSyncProvider.none) ...[
                  const SizedBox(height: 8),
                  Card(
                    elevation: 0,
                    child: ExpansionTile(
                      title: Text(ui(context, "自动同步")),
                      subtitle: Text(
                        _autoSyncEnabled
                            ? ui(context, "已开启")
                            : ui(context, "已关闭"),
                      ),
                      children: [
                        SwitchListTile(
                          title: Text(ui(context, "启用自动同步")),
                          value: _autoSyncEnabled,
                          onChanged: (v) =>
                              _updateAutoSync(() => _autoSyncEnabled = v),
                        ),
                        SwitchListTile(
                          title: Text(ui(context, "启动后同步一次")),
                          subtitle: Text(ui(context, "每次启动后首次解锁时同步")),
                          value: _syncOnStartup,
                          onChanged: _autoSyncEnabled
                              ? (v) => _updateAutoSync(() => _syncOnStartup = v)
                              : null,
                        ),
                        ListTile(
                          title: Text(ui(context, "定时同步")),
                          subtitle: Text(ui(context, "应用在前台且保险库解锁时")),
                          trailing: DropdownButton<int>(
                            value: _syncIntervalMinutes,
                            items: [
                              DropdownMenuItem(
                                value: 0,
                                child: Text(ui(context, "关闭")),
                              ),
                              for (final minutes
                                  in SyncConfig.autoSyncIntervals)
                                DropdownMenuItem(
                                  value: minutes,
                                  child: Text(
                                    ui(context, "每 {0} 分钟", [minutes]),
                                  ),
                                ),
                            ],
                            onChanged: !_autoSyncEnabled
                                ? null
                                : (value) {
                                    if (value != null) {
                                      _updateAutoSync(
                                        () => _syncIntervalMinutes = value,
                                      );
                                    }
                                  },
                          ),
                        ),
                        SwitchListTile(
                          title: Text(ui(context, "修改条目后同步")),
                          value: _syncOnChange,
                          onChanged: _autoSyncEnabled
                              ? (v) => _updateAutoSync(() => _syncOnChange = v)
                              : null,
                        ),
                        SwitchListTile(
                          title: Text(ui(context, "返回应用时同步")),
                          subtitle: Text(ui(context, "距离上次成功同步至少 3 分钟")),
                          value: _syncOnResume,
                          onChanged: _autoSyncEnabled
                              ? (v) => _updateAutoSync(() => _syncOnResume = v)
                              : null,
                        ),
                        SwitchListTile(
                          title: Text(ui(context, "仅通过 Wi-Fi 或有线网络同步")),
                          value: _wifiOnlyAutoSync,
                          onChanged: _autoSyncEnabled
                              ? (v) =>
                                    _updateAutoSync(() => _wifiOnlyAutoSync = v)
                              : null,
                        ),
                      ],
                    ),
                  ),
                ],

                const SizedBox(height: 16),
                // 主操作按钮单独全宽一行，彻底杜绝窄屏下两个按钮文字挤压或重叠
                if (_provider != CloudSyncProvider.none) ...[
                  SizedBox(
                    height: 48,
                    child: FilledButton.icon(
                      onPressed: _busy ? null : _syncNow,
                      icon: Icon(
                        widget.isRestoreFlow
                            ? Icons.cloud_download_rounded
                            : Icons.sync_rounded,
                        size: 20,
                      ),
                      label: Text(
                        widget.isRestoreFlow
                            ? ui(context, "立即从云端恢复")
                            : ui(context, "立即双向同步"),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontWeight: FontWeight.w600),
                      ),
                    ),
                  ),
                  const SizedBox(height: 10),
                  SizedBox(
                    height: 44,
                    child: OutlinedButton.icon(
                      onPressed: _busy ? null : _testConnection,
                      icon: const Icon(Icons.network_check_rounded, size: 18),
                      label: Text(
                        ui(context, "测试连接"),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                  ),
                ] else
                  SizedBox(
                    height: 46,
                    child: OutlinedButton.icon(
                      onPressed: _busy ? null : _saveConfig,
                      icon: const Icon(Icons.save_outlined, size: 18),
                      label: Text(ui(context, "保存离线模式")),
                    ),
                  ),

                if (_statusMsg != null) ...[
                  const SizedBox(height: 14),
                  Card(
                    elevation: 0,
                    color: _isError
                        ? scheme.errorContainer
                        : scheme.secondaryContainer,
                    child: Padding(
                      padding: const EdgeInsets.all(14),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          Text(
                            _statusMsg!,
                            style: TextStyle(
                              color: _isError
                                  ? scheme.onErrorContainer
                                  : scheme.onSecondaryContainer,
                              height: 1.45,
                            ),
                          ),
                          if (_isError && _lastFailureKind != null) ...[
                            const SizedBox(height: 12),
                            if (_lastFailureKind ==
                                    CloudSyncFailureKind.wrongMasterPassword ||
                                _lastFailureKind ==
                                    CloudSyncFailureKind
                                        .previousCloudPasswordRequired ||
                                _lastFailureKind ==
                                    CloudSyncFailureKind
                                        .needMasterPasswordForDecrypt)
                              SizedBox(
                                height: 42,
                                child: OutlinedButton.icon(
                                  onPressed: _busy
                                      ? null
                                      : () async {
                                          final pwd =
                                              await _promptSyncMasterPassword(
                                                title: ui(
                                                  context,
                                                  "使用其他主密码解密云端备份",
                                                ),
                                                hint: ui(
                                                  context,
                                                  "请输入创建该云端备份时所用的 SafeCode 主密码：",
                                                ),
                                              );
                                          if (pwd != null && mounted) {
                                            if (_lastFailureKind ==
                                                CloudSyncFailureKind
                                                    .previousCloudPasswordRequired) {
                                              await _syncNow(
                                                previousCloudPassword: pwd,
                                              );
                                            } else {
                                              await _syncNow(
                                                masterPasswordOverride: pwd,
                                              );
                                            }
                                          }
                                        },
                                  icon: const Icon(Icons.key_rounded, size: 18),
                                  label: Text(ui(context, "输入云端主密码重试")),
                                ),
                              ),
                            if (!widget.isRestoreFlow &&
                                (_lastFailureKind ==
                                        CloudSyncFailureKind
                                            .legacyV1Unreadable ||
                                    _lastFailureKind ==
                                        CloudSyncFailureKind.corruptedRemote ||
                                    _lastFailureKind ==
                                        CloudSyncFailureKind
                                            .previousCloudPasswordRequired ||
                                    _lastFailureKind ==
                                        CloudSyncFailureKind
                                            .wrongMasterPassword)) ...[
                              const SizedBox(height: 8),
                              SizedBox(
                                height: 42,
                                child: FilledButton.icon(
                                  style: FilledButton.styleFrom(
                                    backgroundColor: scheme.error,
                                    foregroundColor: scheme.onError,
                                  ),
                                  onPressed: _busy
                                      ? null
                                      : _confirmOverwriteRemoteWithCurrentDevice,
                                  icon: const Icon(
                                    Icons.cloud_upload_rounded,
                                    size: 18,
                                  ),
                                  label: Text(
                                    ui(context, "用当前设备覆盖云端（重建跨设备格式）"),
                                  ),
                                ),
                              ),
                            ],
                          ],
                          if (_restoreSucceeded && !_isError) ...[
                            const SizedBox(height: 12),
                            SizedBox(
                              height: 42,
                              child: FilledButton.icon(
                                onPressed: () => Navigator.of(context).pop(),
                                icon: const Icon(
                                  Icons.check_circle_outline_rounded,
                                  size: 18,
                                ),
                                label: Text(ui(context, "进入我的保险库")),
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),
                  ),
                ],

                if (cfg.lastSyncAt != null ||
                    _provider != CloudSyncProvider.none) ...[
                  const SizedBox(height: 14),
                  Card(
                    elevation: 0,
                    child: Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 16,
                        vertical: 14,
                      ),
                      child: Row(
                        children: [
                          Icon(
                            cfg.lastSyncAt != null
                                ? Icons.cloud_done_rounded
                                : Icons.schedule_rounded,
                            color: cfg.lastSyncAt != null
                                ? scheme.primary
                                : scheme.onSurfaceVariant,
                          ),
                          const SizedBox(width: 14),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  ui(context, "最近一次同步时间"),
                                  style: theme.textTheme.titleSmall?.copyWith(
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                const SizedBox(height: 3),
                                Text(
                                  cfg.formattedLastSyncAt != null
                                      ? '${cfg.formattedLastSyncAt}（Rev ${cfg.highestSeenRevision}）'
                                      : ui(context, "尚未同步"),
                                  style: theme.textTheme.bodySmall?.copyWith(
                                    color: scheme.onSurfaceVariant,
                                    height: 1.4,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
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
  }
}
