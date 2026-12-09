import 'dart:io';

import 'package:flutter/material.dart';

import '../../core/l10n/app_strings.dart';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/bridge/browser_bridge_provider.dart';
import '../../core/security/android_security_service.dart';
import '../../core/security/session_quick_unlock.dart';
import '../../core/state/vault_providers.dart';
import '../../core/sync/sync_client.dart';
import '../../core/theme/liquid_glass.dart';
import '../../core/update/update_download_provider.dart';
import '../../core/update/update_service.dart';
import '../import_export/import_export_screen.dart';
import 'passkey_settings_screen.dart';
import '../sync/sync_devices_screen.dart';
import '../vault/vault_manage_screen.dart';

class SettingsScreen extends ConsumerWidget {
  const SettingsScreen({super.key});

  Future<void> _saveUnlockOptions(
    BuildContext context,
    WidgetRef ref,
    ClientSecuritySettings options,
  ) async {
    final theme = ref.read(appThemeProvider.notifier);
    try {
      await ref
          .read(vaultSessionProvider.notifier)
          .setQuickUnlockOptions(options);
      theme.setClientSecurity(options);
    } on StateError catch (error) {
      if (context.mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(ui(context, error.message))));
      }
    } catch (_) {
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(ui(context, "系统安全存储不可用，无法调整快捷解锁。"))),
        );
      }
    }
  }

  static const _seedColors = [
    Color(0xFF2563EB),
    Color(0xFF0D9488),
    Color(0xFF7C3AED),
    Color(0xFFDB2777),
    Color(0xFFEA580C),
    Color(0xFF16A34A),
    Color(0xFFDC2626),
  ];

  Future<void> _showChangePasswordDialog(
    BuildContext context,
    WidgetRef ref,
  ) async {
    final oldCtrl = TextEditingController();
    final newCtrl = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(ui(ctx, "修改主密码")),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            TextField(
              controller: oldCtrl,
              obscureText: true,
              decoration: InputDecoration(
                labelText: ui(ctx, "当前主密码"),
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: newCtrl,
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
            child: Text(ui(ctx, "确认修改")),
          ),
        ],
      ),
    );
    if (ok == true && context.mounted) {
      try {
        final currentPassword = oldCtrl.text;
        final newPassword = newCtrl.text;
        final theme = ref.read(appThemeProvider.notifier);
        final cloud = ref.read(cloudSyncEngineProvider);
        await ref
            .read(vaultSessionProvider.notifier)
            .changeMasterPassword(
              currentPassword: currentPassword,
              newPassword: newPassword,
              rotateCloudPassword: () async {
                final config = await theme.loadSyncConfig();
                if (config.provider != CloudSyncProvider.none) {
                  await cloud.rotateMasterPassword(
                    config,
                    previousPassword: currentPassword,
                    newPassword: newPassword,
                  );
                }
              },
            );
        if (context.mounted) {
          ScaffoldMessenger.of(context)
              .showSnackBar(SnackBar(content: Text(ui(context, "主密码已更新"))));
        }
      } catch (e) {
        if (context.mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(content: Text(ui(context, "修改失败: {0}", [e]))),
          );
        }
      }
    }
    oldCtrl.dispose();
    newCtrl.dispose();
  }

  Future<void> _showRegenerateRecoveryKeyDialog(
    BuildContext context,
    WidgetRef ref,
  ) async {
    final pwdCtrl = TextEditingController();
    bool skipPwdCheck = false;
    final action = await showDialog<String>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setState) => AlertDialog(
          title: Text(ui(ctx, "重新生成 256-bit 恢复密钥")),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(ui(ctx, "恢复密钥仅在忘记主密码时用于急救；登录新设备只需主密码配合云同步或加密备份，无需恢复密钥。")),
                const SizedBox(height: 8),
                Text(
                  ui(ctx, "重新生成后，旧的恢复密钥将立即永久作废。"),
                  style: TextStyle(
                    color: Theme.of(ctx).colorScheme.error,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 12),
                if (!skipPwdCheck)
                  TextField(
                    controller: pwdCtrl,
                    obscureText: true,
                    decoration: InputDecoration(
                      labelText: ui(ctx, "输入当前主密码以确认"),
                      border: OutlineInputBorder(),
                    ),
                  ),
                const SizedBox(height: 4),
                CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  dense: true,
                  value: skipPwdCheck,
                  onChanged: (v) => setState(() => skipPwdCheck = v ?? false),
                  title: Text(ui(ctx, "我忘记了主密码（使用当前已解锁会话直接签发）")),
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
              onPressed: () =>
                  Navigator.of(ctx).pop(skipPwdCheck ? 'session' : 'password'),
              child: Text(ui(ctx, "生成新密钥")),
            ),
          ],
        ),
      ),
    );
    final enteredPwd = pwdCtrl.text;
    pwdCtrl.dispose();
    if (action == null || !context.mounted) return;
    if (action == 'password' && enteredPwd.isEmpty) {
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text(ui(context, "请输入当前主密码"))));
      return;
    }

    try {
      final newCode = await ref
          .read(vaultSessionProvider.notifier)
          .regenerateRecoveryKey(
            currentPassword: action == 'password' ? enteredPwd : null,
          );
      if (!context.mounted) return;
      await showDialog<void>(
        context: context,
        barrierDismissible: false,
        builder: (ctx) => AlertDialog(
          title: Text(ui(ctx, "新恢复密钥已生成")),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(ui(ctx, "旧恢复密钥已失效。请妥善离线保存以下新恢复密钥（仅用于忘记主密码时重置）：")),
              const SizedBox(height: 12),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: Theme.of(ctx).colorScheme.surfaceContainerHighest,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: SelectableText(
                  newCode,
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
                await ref.read(androidSecurityProvider).copySensitive(newCode);
                if (ctx.mounted) {
                  ScaffoldMessenger.of(
                    ctx,
                  ).showSnackBar(SnackBar(content: Text(ui(ctx, "新恢复密钥已复制"))));
                }
              },
              child: Text(ui(ctx, "复制")),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: Text(ui(ctx, "我已妥善保存")),
            ),
          ],
        ),
      );
    } catch (e) {
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(ui(context, "重新生成失败: {0}", [e]))),
        );
      }
    }
  }

  Future<void> _confirmEraseAllData(BuildContext context, WidgetRef ref) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(ui(ctx, "抹除本机数据")),
        content: Text(ui(ctx, "这将永久删除本机保险库条目、附件、设备通行密钥和设置。云端同步文件仍可用于恢复保险库。")),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: Text(ui(ctx, "取消")),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(ctx).colorScheme.error,
            ),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: Text(ui(ctx, "确认抹除")),
          ),
        ],
      ),
    );
    if (confirmed != true || !context.mounted) return;
    try {
      await ref
          .read(vaultSessionProvider.notifier)
          .eraseAllLocalData(includeDevicePasskeys: true);
    } catch (_) {
      if (context.mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(ui(context, "抹除本机数据失败，请重试"))));
      }
    }
  }

  Future<void> _runAutoBackupNow(BuildContext context, WidgetRef ref) async {
    try {
      final path = await ref
          .read(vaultRepositoryProvider)
          .createAutoEncryptedBackup();
      ref
          .read(appThemeProvider.notifier)
          .recordAutoBackupCompleted(DateTime.now().toUtc());
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(ui(context, "已加密备份至：{0}", [path]))),
        );
      }
    } catch (e) {
      if (context.mounted) {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text(ui(context, "备份失败: {0}", [e]))));
      }
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final themeState = ref.watch(appThemeProvider);
    final themeNotifier = ref.read(appThemeProvider.notifier);
    final session = ref.watch(vaultSessionProvider);
    final sessionNotifier = ref.read(vaultSessionProvider.notifier);
    final updateDownload = ref.watch(updateDownloadProvider);
    final bridgeState = ref.watch(browserBridgeProvider);
    final windows = VaultSessionNotifier.isWindows;
    final security = themeState.clientSecurity;

    return Scaffold(
      appBar: AppBar(title: Text(ui(context, "设置"))),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(14, 6, 14, 108),
        children: [
          AppGroupedSection(
            collapsible: true,
            leadingIcon: Icons.cloud_sync_rounded,
            title: '数据与同步',
            children: [
              ListTile(
                leading: const Icon(Icons.cloud_sync_outlined),
                title: Text(ui(context, "云端同步")),
                subtitle: themeState.syncConfig.formattedLastSyncAt != null
                    ? Text(
                        ui(context, "最近同步：{0}", [
                          themeState.syncConfig.formattedLastSyncAt,
                        ]),
                      )
                    : (themeState.syncConfig.provider != CloudSyncProvider.none
                          ? Text(ui(context, "尚未同步"))
                          : null),
                trailing: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(
                      ui(context, themeState.syncConfig.providerLabel),
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                    const SizedBox(width: 4),
                    const Icon(Icons.chevron_right_rounded),
                  ],
                ),
                onTap: () => Navigator.of(context).push(
                  SyncDevicesScreen.route(context),
                ),
              ),
              if (BrowserBridgeNotifier.isDesktopPlatform)
                ListTile(
                  leading: const Icon(Icons.extension_rounded),
                  title: Text(ui(context, "浏览器扩展互联")),
                  subtitle: Text(
                    bridgeState.isRunning
                        ? ui(context, "已开启 (127.0.0.1:{0}) · 已配对 {1} 个扩展", [
                            bridgeState.port,
                            bridgeState.pairedClients.length,
                          ])
                        : ui(context, "让 Chrome / Edge 扩展直接读写本机已解锁保险库"),
                  ),
                  trailing: const Icon(Icons.chevron_right_rounded),
                  onTap: () => _showBrowserBridgeDialog(context),
                ),
              ListTile(
                leading: const Icon(Icons.import_export_rounded),
                title: Text(ui(context, "导入、导出与备份")),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: () => Navigator.of(context).push(
                  MaterialPageRoute<void>(
                    builder: (_) => const ImportExportScreen(),
                  ),
                ),
              ),
              ListTile(
                leading: const Icon(Icons.backup_table_rounded),
                title: Text(ui(context, "自动备份")),
                trailing: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    DropdownButton<AutoBackupFrequency>(
                      value: themeState.autoBackupFrequency,
                      underline: const SizedBox.shrink(),
                      items: AutoBackupFrequency.values
                          .map(
                            (f) => DropdownMenuItem(
                              value: f,
                              child: Text(ui(context, f.label)),
                            ),
                          )
                          .toList(),
                      onChanged: (v) {
                        if (v != null) themeNotifier.setAutoBackupFrequency(v);
                      },
                    ),
                    IconButton(
                      tooltip: ui(context, "立即备份"),
                      icon: const Icon(Icons.save_alt_rounded, size: 20),
                      onPressed: () => _runAutoBackupNow(context, ref),
                    ),
                  ],
                ),
              ),
              ListTile(
                leading: const Icon(Icons.folder_copy_outlined),
                title: Text(ui(context, "保险库与分类管理")),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: () => Navigator.of(context).push(
                  MaterialPageRoute<void>(
                    builder: (_) => const VaultManageScreen(),
                  ),
                ),
              ),
            ],
          ),
          AppGroupedSection(
            collapsible: true,
            leadingIcon: Icons.fingerprint_rounded,
            title: '认证',
            children: [
              ListTile(
                leading: const Icon(Icons.bolt_outlined),
                title: Text(ui(context, "快捷解锁")),
                subtitle: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(ui(context, "启用后可在本设备上使用密码前四位解锁")),
                    DropdownButton<bool>(
                      isExpanded: true,
                      value: security.passwordPrefix,
                      items: [
                        DropdownMenuItem(
                          value: false,
                          child: Text(ui(context, "关闭")),
                        ),
                        DropdownMenuItem(
                          value: true,
                          child: Text(ui(context, "密码前四位")),
                        ),
                      ],
                      onChanged: (v) {
                        if (v != null) {
                          _saveUnlockOptions(
                            context,
                            ref,
                            security.copyWith(passwordPrefix: v),
                          );
                        }
                      },
                    ),
                  ],
                ),
              ),
              ListTile(
                leading: const Icon(Icons.event_repeat_outlined),
                title: Text(ui(context, "主密码提醒间隔")),
                subtitle: Text(ui(context, "快捷解锁或生物识别解锁后提醒，不会强制重新验证")),
                trailing: DropdownButton<int>(
                  value: security.reverifyDays,
                  items: ClientSecuritySettings.intervals
                      .map(
                        (days) => DropdownMenuItem(
                          value: days,
                          child: Text(ui(context, "{0} 天", [days])),
                        ),
                      )
                      .toList(),
                  onChanged:
                      !security.passwordPrefix && !session.biometricEnrolled
                      ? null
                      : (v) {
                          if (v != null) {
                            themeNotifier.setClientSecurity(
                              security.copyWith(reverifyDays: v),
                            );
                          }
                        },
                ),
              ),
              SwitchListTile(
                secondary: const Icon(Icons.fingerprint_rounded),
                title: Text(
                  windows
                      ? ui(context, "Windows Hello 解锁")
                      : ui(context, "强生物识别解锁"),
                ),
                subtitle: Text(
                  windows
                      ? (session.biometricAvailable
                            ? ui(context, "启用时需完成 Windows Hello 注册和本机密钥验证")
                            : ui(context, "此设备当前无法使用 Windows Hello 解锁保险库"))
                      : ui(context, "使用符合系统强认证要求的指纹或人脸"),
                ),
                value: session.biometricEnrolled,
                onChanged:
                    !session.biometricAvailable && !session.biometricEnrolled
                    ? null
                    : (v) async {
                        if (v) {
                          final ok = await sessionNotifier
                              .enableBiometricUnlock();
                          if (!ok && context.mounted) {
                            ScaffoldMessenger.of(context).showSnackBar(
                              SnackBar(
                                content: Text(
                                  windows
                                      ? ui(
                                          context,
                                          "Windows Hello 验证已取消或此设备不支持密钥解封",
                                        )
                                      : ui(context, "生物识别启用取消或失败"),
                                ),
                              ),
                            );
                          }
                        } else {
                          await sessionNotifier.disableBiometricUnlock();
                        }
                      },
              ),
            ],
          ),
          AppGroupedSection(
            collapsible: true,
            leadingIcon: Icons.lock_clock_rounded,
            title: '锁定',
            children: [
              if (windows) ...[
                SwitchListTile(
                  title: Text(ui(context, "锁定计算机时锁定")),
                  value: security.lockWithWindows,
                  onChanged: (v) => themeNotifier.setClientSecurity(
                    security.copyWith(lockWithWindows: v),
                  ),
                ),
                SwitchListTile(
                  title: Text(ui(context, "关闭窗口时锁定")),
                  value: security.lockOnClose,
                  onChanged: (v) => themeNotifier.setClientSecurity(
                    security.copyWith(lockOnClose: v),
                  ),
                ),
              ],
              SwitchListTile(
                secondary: const Icon(Icons.exit_to_app_rounded),
                title: Text(
                  windows ? ui(context, "切到后台时锁定") : ui(context, "切后台立即锁定"),
                ),
                value: themeState.lockOnExit,
                onChanged: (v) {
                  themeNotifier.setLockOnExit(v);
                  sessionNotifier.lockOnExit = v;
                },
              ),
              if (windows)
                ListTile(
                  leading: const Icon(Icons.timer_outlined),
                  title: Text(
                    themeState.idleLockMinutes == 0
                        ? ui(context, "无操作时自动锁定：从不")
                        : ui(context, "无操作时自动锁定：{0} 分钟", [
                            themeState.idleLockMinutes,
                          ]),
                  ),
                  subtitle: Slider(
                    value: themeState.idleLockMinutes.clamp(0, 60).toDouble(),
                    max: 60,
                    divisions: 60,
                    label: themeState.idleLockMinutes == 0
                        ? ui(context, "从不")
                        : ui(context, "{0} 分钟", [themeState.idleLockMinutes]),
                    onChanged: (minutes) {
                      themeNotifier.setIdleLockMinutes(minutes.round());
                      sessionNotifier.updateIdleLockMinutes(minutes.round());
                    },
                  ),
                )
              else
                ListTile(
                  leading: const Icon(Icons.timer_outlined),
                  title: Text(ui(context, "自动锁定时间")),
                  trailing: DropdownButton<int>(
                    value: themeState.idleLockMinutes,
                    underline: const SizedBox.shrink(),
                    items: const [1, 3, 5, 10, 15, 30]
                        .map(
                          (m) => DropdownMenuItem(
                            value: m,
                            child: Text(ui(context, "{0} 分钟", [m])),
                          ),
                        )
                        .toList(),
                    onChanged: (v) {
                      if (v != null) {
                        themeNotifier.setIdleLockMinutes(v);
                        sessionNotifier.updateIdleLockMinutes(v);
                      }
                    },
                  ),
                ),
              ListTile(
                leading: const Icon(Icons.lock_rounded),
                title: Text(
                  windows ? ui(context, "立即锁定保险库") : ui(context, "立即锁定"),
                ),
                onTap: () => WidgetsBinding.instance.addPostFrameCallback((_) {
                  sessionNotifier.lock();
                }),
              ),
            ],
          ),
          AppGroupedSection(
            collapsible: true,
            leadingIcon: Icons.verified_user_rounded,
            title: '安全管理',
            children: [
              ListTile(
                leading: const Icon(Icons.local_fire_department_outlined),
                title: Text(ui(context, "数据自毁（错误次数上限）")),
                trailing: DropdownButton<int>(
                  value: themeState.maxFailedAttemptsBeforeWipe,
                  underline: const SizedBox.shrink(),
                  items: [
                    DropdownMenuItem(value: 0, child: Text(ui(context, "无限制"))),
                    DropdownMenuItem(value: 3, child: Text(ui(context, "3 次"))),
                    DropdownMenuItem(value: 5, child: Text(ui(context, "5 次"))),
                    DropdownMenuItem(
                      value: 10,
                      child: Text(ui(context, "10 次")),
                    ),
                  ],
                  onChanged: (v) {
                    if (v != null) {
                      themeNotifier.setMaxFailedAttemptsBeforeWipe(v);
                      sessionNotifier.maxFailedAttemptsBeforeWipe = v;
                    }
                  },
                ),
              ),
              SwitchListTile(
                secondary: const Icon(Icons.screenshot_monitor_rounded),
                title: Text(ui(context, "防截屏保护")),
                value: themeState.screenSecure,
                onChanged: (v) => themeNotifier.setScreenSecure(v),
              ),
              ListTile(
                leading: const Icon(Icons.content_paste_off_rounded),
                title: Text(ui(context, "自动清除剪贴板")),
                trailing: DropdownButton<int>(
                  value: themeState.autoClearClipboard
                      ? themeState.clipboardClearSeconds
                      : 0,
                  underline: const SizedBox.shrink(),
                  items: [
                    DropdownMenuItem(value: 0, child: Text(ui(context, "关闭"))),
                    DropdownMenuItem(
                      value: 15,
                      child: Text(ui(context, "15 秒")),
                    ),
                    DropdownMenuItem(
                      value: 30,
                      child: Text(ui(context, "30 秒")),
                    ),
                    DropdownMenuItem(
                      value: 60,
                      child: Text(ui(context, "60 秒")),
                    ),
                    DropdownMenuItem(
                      value: 120,
                      child: Text(ui(context, "120 秒")),
                    ),
                  ],
                  onChanged: (v) {
                    if (v != null) themeNotifier.setClipboardClearSeconds(v);
                  },
                ),
              ),
              ListTile(
                leading: const Icon(Icons.key_rounded),
                title: Text(ui(context, "修改主密码")),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: () => _showChangePasswordDialog(context, ref),
              ),
              ListTile(
                leading: const Icon(Icons.vpn_key_outlined),
                title: Text(ui(context, "重新生成恢复密钥")),
                subtitle: Text(ui(context, "遗失或泄露时轮换新恢复密钥，旧密钥立即作废")),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: () => _showRegenerateRecoveryKeyDialog(context, ref),
              ),
              ListTile(
                leading: Icon(
                  Icons.delete_forever_outlined,
                  color: Theme.of(context).colorScheme.error,
                ),
                title: Text(
                  ui(context, "抹除本机数据"),
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
                onTap: () => _confirmEraseAllData(context, ref),
              ),
            ],
          ),
          AppGroupedSection(
            collapsible: true,
            leadingIcon: Icons.auto_fix_high_rounded,
            title: '自动填充与偏好',
            children: [
              if (Platform.isAndroid)
                ListTile(
                  leading: const Icon(Icons.key_rounded),
                  title: Text(ui(context, "通行密钥")),
                  trailing: const Icon(Icons.chevron_right_rounded),
                  onTap: () {
                    final security = ref.read(androidSecurityProvider);
                    Navigator.of(context).push(
                      MaterialPageRoute<void>(
                        builder: (_) =>
                            PasskeySettingsScreen(security: security),
                      ),
                    );
                  },
                ),
              if (Platform.isAndroid)
                ListTile(
                  leading: const Icon(Icons.auto_fix_high_rounded),
                  title: Text(ui(context, "系统自动填充")),
                  trailing: const Icon(Icons.chevron_right_rounded),
                  onTap: () => _showAutofillStatus(context, ref),
                ),
              if (Platform.isAndroid)
                ListTile(
                  leading: const Icon(Icons.verified_user_outlined),
                  title: Text(ui(context, "管理网站填充浏览器")),
                  onTap: () => ref
                      .read(androidSecurityProvider)
                      .confirmAutofillBrowser(),
                ),
              SwitchListTile(
                secondary: const Icon(Icons.pin_outlined),
                title: Text(ui(context, "填充后自动复制动态口令")),
                value: themeState.autofillCopyTotp,
                onChanged: (v) => themeNotifier.setAutofillCopyTotp(v),
              ),
              SwitchListTile(
                secondary: const Icon(Icons.keyboard_alt_outlined),
                title: Text(ui(context, "在输入法中显示自动填充")),
                subtitle: Text(ui(context, "关闭后改用系统浮动候选，适合小布等键盘")),
                value: themeState.autofillInlineSuggestions,
                onChanged: (v) => themeNotifier.setAutofillInlineSuggestions(v),
              ),
              SwitchListTile(
                secondary: const Icon(Icons.touch_app_outlined),
                title: Text(ui(context, "键盘弹出后保留填充入口")),
                subtitle: Text(ui(context, "首次开启会打开系统无障碍设置；候选消失后可点击悬浮入口重新唤起")),
                value: themeState.autofillAccessibilityFallback,
                onChanged: (v) async {
                  themeNotifier.setAutofillAccessibilityFallback(v);
                  if (v) {
                    await ref
                        .read(androidSecurityProvider)
                        .openAutofillAccessibilitySettings();
                  }
                },
              ),
              SwitchListTile(
                secondary: const Icon(Icons.public_rounded),
                title: Text(ui(context, "使用内置浏览器")),
                value: themeState.useBuiltInBrowser,
                onChanged: (v) => themeNotifier.setUseBuiltInBrowser(v),
              ),
              SwitchListTile(
                secondary: const Icon(Icons.star_outline_rounded),
                title: Text(ui(context, "收藏置顶")),
                value: themeState.favoritesOnTop,
                onChanged: (v) => themeNotifier.setFavoritesOnTop(v),
              ),
              SwitchListTile(
                secondary: const Icon(Icons.search_rounded),
                title: Text(ui(context, "允许按密码搜索")),
                value: themeState.searchByPassword,
                onChanged: (v) => themeNotifier.setSearchByPassword(v),
              ),
              ListTile(
                leading: const Icon(Icons.hourglass_bottom_rounded),
                title: Text(ui(context, "项目到期预警")),
                trailing: DropdownButton<int>(
                  value: themeState.expiryWarningDays,
                  underline: const SizedBox.shrink(),
                  items: const [7, 15, 30, 60, 90]
                      .map(
                        (d) => DropdownMenuItem(
                          value: d,
                          child: Text(ui(context, "{0} 天", [d])),
                        ),
                      )
                      .toList(),
                  onChanged: (v) {
                    if (v != null) themeNotifier.setExpiryWarningDays(v);
                  },
                ),
              ),
            ],
          ),
          AppGroupedSection(
            collapsible: true,
            leadingIcon: Icons.palette_rounded,
            title: '外观与语言',
            children: [
              SwitchListTile(
                secondary: const Icon(Icons.auto_awesome_rounded),
                title: Text(ui(context, "液态玻璃主题")),
                value: themeState.liquidGlass,
                onChanged: (v) => themeNotifier.setLiquidGlass(v),
              ),
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 12, 16, 12),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    SegmentedButton<ThemeMode>(
                      showSelectedIcon: false,
                      segments: [
                        ButtonSegment(
                          value: ThemeMode.system,
                          label: Text(ui(context, "跟随系统")),
                        ),
                        ButtonSegment(
                          value: ThemeMode.light,
                          label: Text(ui(context, "浅色")),
                        ),
                        ButtonSegment(
                          value: ThemeMode.dark,
                          label: Text(ui(context, "深色")),
                        ),
                      ],
                      selected: {themeState.mode},
                      onSelectionChanged: (s) =>
                          themeNotifier.setThemeMode(s.first),
                    ),
                    const SizedBox(height: 14),
                    Row(
                      children: [
                        Text(
                          themeState.liquidGlass
                              ? ui(context, "液态玻璃与界面强调色")
                              : ui(context, "界面强调色"),
                          style: Theme.of(context).textTheme.labelMedium
                              ?.copyWith(
                                color: Theme.of(context)
                                    .colorScheme
                                    .onSurfaceVariant,
                              ),
                        ),
                        const Spacer(),
                        Text(
                          _colorToHex(themeState.seedColor),
                          style: Theme.of(context).textTheme.labelSmall
                              ?.copyWith(
                                fontFamily: 'monospace',
                                color: Theme.of(context)
                                    .colorScheme
                                    .onSurfaceVariant,
                              ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 10),
                    Wrap(
                      spacing: 12,
                      runSpacing: 10,
                      children: [
                        ..._seedColors.map((c) {
                          final selected =
                              c.toARGB32() == themeState.seedColor.toARGB32();
                          return GestureDetector(
                            onTap: () => themeNotifier.setSeedColor(c),
                            child: CircleAvatar(
                              radius: 17,
                              backgroundColor: c,
                              child: selected
                                  ? const Icon(
                                      Icons.check_rounded,
                                      color: Colors.white,
                                      size: 18,
                                    )
                                  : null,
                            ),
                          );
                        }),
                        Builder(
                          builder: (ctx) {
                            final scheme = Theme.of(ctx).colorScheme;
                            final isCustom = !_seedColors.any(
                              (c) =>
                                  c.toARGB32() ==
                                  themeState.seedColor.toARGB32(),
                            );
                            return Tooltip(
                              message: ui(ctx, "自定义强调色"),
                              child: GestureDetector(
                                onTap: () => _showCustomAccentColorDialog(
                                  context,
                                  themeState.seedColor,
                                  themeNotifier.setSeedColor,
                                ),
                                child: Container(
                                  width: 34,
                                  height: 34,
                                  decoration: BoxDecoration(
                                    shape: BoxShape.circle,
                                    color: isCustom
                                        ? themeState.seedColor
                                        : scheme.surfaceContainerHighest,
                                    border: Border.all(
                                      color: isCustom
                                          ? scheme.onSurface
                                          : scheme.outlineVariant,
                                      width: isCustom ? 2 : 1.2,
                                    ),
                                  ),
                                  child: Icon(
                                    Icons.palette_outlined,
                                    size: 18,
                                    color: isCustom
                                        ? (themeState.seedColor
                                                      .computeLuminance() >
                                                  0.55
                                              ? Colors.black87
                                              : Colors.white)
                                        : scheme.onSurfaceVariant,
                                  ),
                                ),
                              ),
                            );
                          },
                        ),
                      ],
                    ),
                  ],
                ),
              ),
              ListTile(
                leading: const Icon(Icons.translate_rounded),
                title: Text(ui(context, "语言")),
                trailing: DropdownButton<String>(
                  value:
                      '${themeState.locale.languageCode}_${themeState.locale.countryCode}',
                  underline: const SizedBox.shrink(),
                  items: const [
                    DropdownMenuItem(value: 'zh_CN', child: Text('简体中文')),
                    DropdownMenuItem(value: 'zh_TW', child: Text('繁體中文')),
                    DropdownMenuItem(value: 'en_US', child: Text('English')),
                  ],
                  onChanged: (v) {
                    if (v == 'zh_CN') {
                      themeNotifier.setLocale(const Locale('zh', 'CN'));
                    } else if (v == 'zh_TW') {
                      themeNotifier.setLocale(const Locale('zh', 'TW'));
                    } else if (v == 'en_US') {
                      themeNotifier.setLocale(const Locale('en', 'US'));
                    }
                  },
                ),
              ),
            ],
          ),
          AppGroupedSection(
            collapsible: true,
            leadingIcon: Icons.info_outline_rounded,
            title: '关于与更新',
            children: [
              SwitchListTile(
                secondary: const Icon(Icons.update_rounded),
                title: Text(ui(context, "自动检查更新")),
                subtitle: Text(ui(context, "启动后首次解锁时检查，有新版本时提醒")),
                value: themeState.autoCheckUpdates,
                onChanged: themeNotifier.setAutoCheckUpdates,
              ),
              ListTile(
                leading: const Icon(Icons.system_update_alt_rounded),
                title: Text(
                  updateDownload.isDownloading
                      ? ui(context, "正在下载更新")
                      : updateDownload.isCompleted
                      ? ui(context, "更新安装包已就绪")
                      : ui(context, "检查更新"),
                ),
                subtitle: Text(
                  _formatUpdateTileSubtitle(context, updateDownload),
                ),
                trailing: updateDownload.isDownloading
                    ? SizedBox(
                        width: 20,
                        height: 20,
                        child: CircularProgressIndicator(
                          value: updateDownload.progress,
                          strokeWidth: 2.4,
                        ),
                      )
                    : const Icon(Icons.chevron_right_rounded),
                onTap: () {
                  if (updateDownload.isDownloading ||
                      updateDownload.isCompleted) {
                    _showUpdateDownloadDialog(context, ref);
                  } else if (updateDownload.isFailed &&
                      updateDownload.asset != null) {
                    _downloadAndPromptInstall(
                      context,
                      ref,
                      updateDownload.asset!,
                    );
                  } else {
                    _checkForUpdates(context, ref);
                  }
                },
              ),
              ListTile(
                leading: const Icon(Icons.info_outline_rounded),
                title: Text(ui(context, "关于 SafeCode")),
                trailing: Text(
                  'v${UpdateService.currentVersion}',
                  style: Theme.of(context).textTheme.bodySmall,
                ),
                onTap: () => showAboutDialog(
                  context: context,
                  applicationName: 'SafeCode',
                  applicationVersion: 'v${UpdateService.currentVersion}',
                  children: [
                    ListTile(
                      contentPadding: EdgeInsets.zero,
                      title: Text(ui(context, "项目地址")),
                      subtitle: const Text(UpdateService.projectUrl),
                      trailing: const Icon(Icons.open_in_new_rounded, size: 18),
                      onTap: () => _openExternalUrl(
                        context,
                        ref,
                        UpdateService.projectUrl,
                      ),
                    ),
                    for (final (name, role, url) in [
                      (
                        'KeePassDX',
                        ui(context, "参考登录字段识别和建议展示"),
                        'https://github.com/Kunzisoft/KeePassDX',
                      ),
                      (
                        'Bitwarden Android',
                        ui(context, "参考表单分组和键盘内建议"),
                        'https://github.com/bitwarden/android',
                      ),
                      (
                        'AndroidX Autofill',
                        ui(context, "用于构建安卓键盘内建议"),
                        'https://developer.android.com/jetpack/androidx/releases/autofill',
                      ),
                    ])
                      ListTile(
                        contentPadding: EdgeInsets.zero,
                        title: Text(name),
                        subtitle: Text(role),
                        trailing: const Icon(
                          Icons.open_in_new_rounded,
                          size: 18,
                        ),
                        onTap: () => _openExternalUrl(context, ref, url),
                      ),
                  ],
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Future<void> _showAutofillStatus(BuildContext context, WidgetRef ref) async {
    final security = ref.read(androidSecurityProvider);
    try {
      final status = await security.getAutofillStatus();
      if (!context.mounted) return;
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(ui(ctx, "系统自动填充")),
          content: Text(
            status.supported
                ? ui(
                    ctx,
                    "{0}\n{1}\n\nChrome 需要在浏览器的「自动填充服务」中选用其他服务。网页没有自动弹出建议时，可尝试长按登录框并选择「自动填充」。",
                    [
                      status.enabled
                          ? ui(ctx, "系统已启用 SafeCode。")
                          : ui(ctx, "请在系统设置里选择 SafeCode CL。旧版 SafeCode 的自动填充选择不会迁移。"),
                      status.browserTrusted
                          ? ui(ctx, "当前默认浏览器已授权。")
                          : ui(ctx, "当前默认浏览器尚未授权。"),
                    ],
                  )
                : ui(ctx, "当前设备未提供 Android 系统自动填充。"),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: Text(ui(ctx, "关闭")),
            ),
            if (status.supported)
              TextButton(
                onPressed: () {
                  Navigator.pop(ctx);
                  security.confirmAutofillBrowser();
                },
                child: Text(ui(ctx, "管理网站填充浏览器")),
              ),
            if (status.supported)
              FilledButton(
                onPressed: () async {
                  Navigator.pop(ctx);
                  try {
                    await security.openAutofillSettings();
                  } on PlatformException catch (e) {
                    if (context.mounted) {
                      ScaffoldMessenger.of(context).showSnackBar(
                        SnackBar(
                          content: Text(e.message ?? ui(ctx, "无法打开系统自动填充设置")),
                        ),
                      );
                    }
                  }
                },
                child: Text(ui(ctx, "打开系统设置")),
              ),
          ],
        ),
      );
    } on PlatformException catch (e) {
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(e.message ?? ui(context, "无法读取自动填充状态"))),
        );
      }
    }
  }

  static String _colorToHex(Color color) {
    final rgb = color.toARGB32() & 0x00FFFFFF;
    return '#${rgb.toRadixString(16).padLeft(6, '0').toUpperCase()}';
  }

  static Color? _tryParseHexColor(String raw) {
    final cleaned = raw.trim().replaceFirst('#', '');
    if (!RegExp(r'^[0-9a-fA-F]{6}$').hasMatch(cleaned)) return null;
    final val = int.tryParse(cleaned, radix: 16);
    if (val == null) return null;
    return Color(0xFF000000 | val);
  }

  Future<void> _showCustomAccentColorDialog(
    BuildContext context,
    Color initial,
    void Function(Color color) onApply,
  ) async {
    var hsl = HSLColor.fromColor(initial);
    final hexCtrl = TextEditingController(text: _colorToHex(initial));
    String? hexError;

    final picked = await showDialog<Color>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) {
          final current = hsl.toColor();
          final onPreview = current.computeLuminance() > 0.55
              ? Colors.black87
              : Colors.white;
          void updateFromHsl(HSLColor next) {
            setDialogState(() {
              hsl = next;
              hexError = null;
              hexCtrl.text = _colorToHex(next.toColor());
            });
          }

          return AlertDialog(
            title: Text(ui(ctx, "自定义强调色")),
            content: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Container(
                    height: 56,
                    decoration: BoxDecoration(
                      borderRadius: BorderRadius.circular(14),
                      gradient: LinearGradient(
                        colors: [
                          current,
                          hsl.withHue((hsl.hue + 34) % 360).toColor(),
                        ],
                      ),
                    ),
                    alignment: Alignment.center,
                    child: Text(
                      ui(ctx, "预览 {0}", [_colorToHex(current)]),
                      style: TextStyle(
                        color: onPreview,
                        fontWeight: FontWeight.w700,
                        fontFamily: 'monospace',
                      ),
                    ),
                  ),
                  const SizedBox(height: 14),
                  Text(
                    ui(ctx, "色相 ({0}°)", [hsl.hue.round()]),
                    style: Theme.of(ctx).textTheme.labelMedium,
                  ),
                  Slider(
                    value: hsl.hue,
                    min: 0,
                    max: 360,
                    activeColor: current,
                    onChanged: (v) => updateFromHsl(hsl.withHue(v)),
                  ),
                  Text(
                    ui(ctx, "饱和度 ({0}%)", [(hsl.saturation * 100).round()]),
                    style: Theme.of(ctx).textTheme.labelMedium,
                  ),
                  Slider(
                    value: hsl.saturation,
                    min: 0.05,
                    max: 1.0,
                    activeColor: current,
                    onChanged: (v) => updateFromHsl(hsl.withSaturation(v)),
                  ),
                  Text(
                    ui(ctx, "亮度 ({0}%)", [(hsl.lightness * 100).round()]),
                    style: Theme.of(ctx).textTheme.labelMedium,
                  ),
                  Slider(
                    value: hsl.lightness.clamp(0.18, 0.82),
                    min: 0.18,
                    max: 0.82,
                    activeColor: current,
                    onChanged: (v) => updateFromHsl(hsl.withLightness(v)),
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    controller: hexCtrl,
                    decoration: InputDecoration(
                      labelText: ui(ctx, "十六进制色值 (#RRGGBB)"),
                      errorText: hexError,
                      border: const OutlineInputBorder(),
                      isDense: true,
                    ),
                    onChanged: (v) {
                      final parsed = _tryParseHexColor(v);
                      setDialogState(() {
                        if (parsed != null) {
                          hsl = HSLColor.fromColor(parsed);
                          hexError = null;
                        } else {
                          hexError = ui(ctx, "请输入 6 位十六进制色值，如 #3B82F6");
                        }
                      });
                    },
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
                onPressed: hexError == null
                    ? () => Navigator.of(ctx).pop(current)
                    : null,
                child: Text(ui(ctx, "应用")),
              ),
            ],
          );
        },
      ),
    );
    hexCtrl.dispose();
    if (picked != null) {
      onApply(picked);
    }
  }

  Future<void> _openExternalUrl(
    BuildContext context,
    WidgetRef ref,
    String url,
  ) async {
    try {
      if (Platform.isAndroid) {
        final opened = await ref
            .read(androidSecurityProvider)
            .openExternalUrl(url);
        if (opened) return;
      } else if (Platform.isWindows) {
        await Process.start('explorer.exe', [url]);
        return;
      } else if (Platform.isMacOS) {
        await Process.start('open', [url]);
        return;
      } else if (Platform.isLinux) {
        await Process.start('xdg-open', [url]);
        return;
      }
    } catch (_) {}
    await Clipboard.setData(ClipboardData(text: url));
    if (context.mounted) {
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(SnackBar(content: Text(ui(context, "未能唤起系统浏览器，已复制链接"))));
    }
  }

  Future<void> _revealInFolder(File file) async {
    try {
      if (Platform.isWindows) {
        await Process.start('explorer', ['/select,', file.path]);
      } else if (Platform.isMacOS) {
        await Process.start('open', ['-R', file.path]);
      } else if (Platform.isLinux) {
        await Process.start('xdg-open', [file.parent.path]);
      }
    } catch (_) {}
  }

  Future<void> _installAndroidApk(
    BuildContext context,
    WidgetRef ref,
    File file,
  ) async {
    try {
      final status = await ref
          .read(androidSecurityProvider)
          .installApk(file.path);
      if (!context.mounted) return;
      if (status == 'permission_required') {
        await showDialog<void>(
          context: context,
          builder: (ctx) => AlertDialog(
            title: Text(ui(ctx, "需要授权“安装未知应用”")),
            content: Text(ui(ctx, "请在刚打开的系统设置中允许 SafeCode 安装应用，然后返回点击「继续安装」。")),
            actions: [
              TextButton(
                onPressed: () => Navigator.of(ctx).pop(),
                child: Text(ui(ctx, "稍后")),
              ),
              FilledButton(
                onPressed: () {
                  Navigator.of(ctx).pop();
                  _installAndroidApk(context, ref, file);
                },
                child: Text(ui(ctx, "继续安装")),
              ),
            ],
          ),
        );
      } else if (status != 'started') {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text(ui(context, "当前环境不支持直接拉起安装器"))));
      }
    } on ApkInstallException catch (e) {
      if (context.mounted) {
        await showDialog<void>(
          context: context,
          builder: (ctx) => AlertDialog(
            title: Text(ui(ctx, "无法安装更新")),
            content: SingleChildScrollView(child: Text(e.message)),
            actions: [
              TextButton(
                onPressed: () => Navigator.of(ctx).pop(),
                child: Text(ui(ctx, "关闭")),
              ),
            ],
          ),
        );
      }
    } catch (e) {
      if (context.mounted) {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text(ui(context, "拉起安装失败：{0}", [e]))));
      }
    }
  }

  Future<void> _showBrowserBridgeDialog(BuildContext context) async {
    await showDialog<void>(
      context: context,
      builder: (dialogCtx) => Consumer(
        builder: (ctx, dialogRef, _) {
          final bridge = dialogRef.watch(browserBridgeProvider);
          final notifier = dialogRef.read(browserBridgeProvider.notifier);
          return AlertDialog(
            title: Text(ui(ctx, "浏览器扩展互联")),
            content: SizedBox(
              width: 380,
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: Text(ui(ctx, "开启本机加密桥接")),
                    subtitle: Text(
                      bridge.isRunning
                          ? ui(ctx, "监听 127.0.0.1:{0}（ECDH + AES-256-GCM）", [
                              bridge.port,
                            ])
                          : ui(ctx, "仅监听本机回环地址，拒绝普通网页访问"),
                    ),
                    value: bridge.isRunning,
                    onChanged: (enabled) {
                      if (enabled) {
                        notifier.start();
                      } else {
                        notifier.stop();
                      }
                    },
                  ),
                  if (bridge.errorMessage != null)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 8),
                      child: Text(
                        bridge.errorMessage!,
                        style: TextStyle(
                          color: Theme.of(ctx).colorScheme.error,
                          fontSize: 12,
                        ),
                      ),
                    ),
                  if (bridge.pairingCode != null) ...[
                    const SizedBox(height: 8),
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: Theme.of(ctx).colorScheme.primaryContainer,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Column(
                        children: [
                          Text(
                            ui(ctx, "一次性配对码（5 分钟内有效）"),
                            style: TextStyle(fontSize: 12),
                          ),
                          const SizedBox(height: 6),
                          SelectableText(
                            '${bridge.pairingCode!.substring(0, 3)} ${bridge.pairingCode!.substring(3)}',
                            style: const TextStyle(
                              fontSize: 26,
                              fontWeight: FontWeight.bold,
                              letterSpacing: 4,
                              fontFamily: 'monospace',
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                  const SizedBox(height: 12),
                  if (bridge.pairedClients.isNotEmpty) ...[
                    Text(
                      ui(ctx, "已配对的浏览器扩展 ({0})", [bridge.pairedClients.length]),
                      style: Theme.of(ctx).textTheme.labelMedium,
                    ),
                    const SizedBox(height: 6),
                    for (final c in bridge.pairedClients)
                      ListTile(
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        leading: const Icon(Icons.public_rounded, size: 18),
                        title: Text(c.clientName),
                        trailing: TextButton(
                          onPressed: () => notifier.revokeClient(c.clientId),
                          child: Text(ui(ctx, "撤销")),
                        ),
                      ),
                  ],
                ],
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.of(ctx).pop(),
                child: Text(ui(ctx, "关闭")),
              ),
              FilledButton(
                onPressed: () => notifier.generatePairingCode(),
                child: Text(
                  bridge.pairingCode == null
                      ? ui(ctx, "生成配对码")
                      : ui(ctx, "刷新配对码"),
                ),
              ),
            ],
          );
        },
      ),
    );
  }

  String _formatUpdateTileSubtitle(
    BuildContext context,
    UpdateDownloadState dl,
  ) {
    if (dl.isDownloading) {
      final recMb = (dl.receivedBytes / (1024 * 1024)).toStringAsFixed(2);
      final totMb = dl.totalBytes > 0
          ? ' / ${(dl.totalBytes / (1024 * 1024)).toStringAsFixed(2)} MB'
          : ' MB';
      final pct = dl.progress != null
          ? ' (${(dl.progress! * 100).toStringAsFixed(0)}%)'
          : '';
      return '${dl.asset?.name ?? ui(context, '安装包')} · $recMb$totMb$pct';
    }
    if (dl.isCompleted && dl.asset != null) {
      return ui(context, '{0} 已下载完成，点击立即安装', [dl.asset!.name]);
    }
    if (dl.isFailed && dl.asset != null) {
      return ui(context, '下载中断（支持断点续传），点击继续下载');
    }
    return ui(context, '检测 GitHub Releases 最新版本');
  }

  Future<void> _downloadAndPromptInstall(
    BuildContext context,
    WidgetRef ref,
    UpdateAsset asset,
  ) async {
    ref.read(updateDownloadProvider.notifier).startDownload(asset);
    await _showUpdateDownloadDialog(context, ref);
  }

  Future<void> _showUpdateDownloadDialog(
    BuildContext context,
    WidgetRef ref,
  ) async {
    await showDialog<void>(
      context: context,
      barrierDismissible: true,
      builder: (dialogCtx) => Consumer(
        builder: (ctx, dialogRef, _) {
          final dl = dialogRef.watch(updateDownloadProvider);
          final notifier = dialogRef.read(updateDownloadProvider.notifier);

          if (dl.isCompleted && dl.downloadedFile != null && dl.asset != null) {
            final file = dl.downloadedFile!;
            final asset = dl.asset!;
            return AlertDialog(
              title: Text(ui(ctx, "安装包已下载完成")),
              content: Text(
                Platform.isAndroid
                    ? ui(ctx, "安装包「{0}」已下载完成，可直接点击下方按钮安装更新。", [asset.name])
                    : ui(ctx, "保存路径：\n{0}", [file.path]),
              ),
              actions: [
                TextButton(
                  onPressed: () => Navigator.of(ctx).pop(),
                  child: Text(ui(ctx, "稍后安装")),
                ),
                if (!Platform.isAndroid)
                  TextButton(
                    onPressed: () {
                      Navigator.of(ctx).pop();
                      _revealInFolder(file);
                    },
                    child: Text(ui(ctx, "打开所在文件夹")),
                  ),
                if (Platform.isAndroid)
                  FilledButton(
                    onPressed: () {
                      Navigator.of(ctx).pop();
                      _installAndroidApk(context, ref, file);
                    },
                    child: Text(ui(ctx, "立即安装")),
                  ),
              ],
            );
          }

          if (dl.status == UpdateDownloadStatus.cancelled) {
            return AlertDialog(
              title: Text(ui(ctx, "已取消下载")),
              content: Text(ui(ctx, "安装包下载已取消。")),
              actions: [
                TextButton(
                  onPressed: () {
                    notifier.reset();
                    Navigator.of(ctx).pop();
                  },
                  child: Text(ui(ctx, "关闭")),
                ),
              ],
            );
          }

          if (dl.isFailed) {
            return AlertDialog(
              title: Text(ui(ctx, "下载中断")),
              content: Text(
                ui(ctx, "安装包下载中断：{0}\n\n已下载的分片已保留，点击「继续下载」可断点续传。", [
                  dl.errorMessage ?? ui(ctx, "网络异常"),
                ]),
              ),
              actions: [
                TextButton(
                  onPressed: () => Navigator.of(ctx).pop(),
                  child: Text(ui(ctx, "关闭")),
                ),
                if (dl.asset != null)
                  FilledButton(
                    onPressed: () => notifier.startDownload(dl.asset!),
                    child: Text(ui(ctx, "继续下载")),
                  ),
              ],
            );
          }

          final ratio = dl.progress;
          final pct = ratio != null
              ? ' (${(ratio * 100).toStringAsFixed(0)}%)'
              : '';
          final recMb = (dl.receivedBytes / (1024 * 1024)).toStringAsFixed(2);
          final totMb = dl.totalBytes > 0
              ? ' / ${(dl.totalBytes / (1024 * 1024)).toStringAsFixed(2)} MB$pct'
              : ' MB';

          return AlertDialog(
            title: Text(ui(ctx, "正在下载安装包")),
            content: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  dl.asset?.name ?? '',
                  style: const TextStyle(fontSize: 13),
                ),
                const SizedBox(height: 12),
                LinearProgressIndicator(value: ratio),
                const SizedBox(height: 8),
                Text('$recMb$totMb', style: const TextStyle(fontSize: 12)),
                if (dl.activeSourceLabel != null &&
                    dl.activeSourceLabel!.isNotEmpty) ...[
                  const SizedBox(height: 4),
                  Text(
                    ui(ctx, "当前线路：{0}", [dl.activeSourceLabel]),
                    style: Theme.of(ctx).textTheme.bodySmall,
                  ),
                ],
                const SizedBox(height: 8),
                Text(
                  ui(ctx, "下载期间不会触发空闲锁屏；即使切出或锁定软件，也可继续或断点续传。"),
                  style: Theme.of(ctx).textTheme.bodySmall,
                ),
              ],
            ),
            actions: [
              TextButton(
                onPressed: () => notifier.cancelDownload(),
                child: Text(ui(ctx, "取消下载")),
              ),
              FilledButton.tonal(
                onPressed: () => Navigator.of(ctx).pop(),
                child: Text(ui(ctx, "后台下载")),
              ),
            ],
          );
        },
      ),
    );
  }

  Future<void> _checkForUpdates(BuildContext context, WidgetRef ref) async {
    showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => AlertDialog(
        content: Row(
          children: [
            SizedBox(
              width: 22,
              height: 22,
              child: CircularProgressIndicator(strokeWidth: 2.4),
            ),
            SizedBox(width: 16),
            Text(ui(context, "正在检测最新版本...")),
          ],
        ),
      ),
    );

    UpdateCheckResult? result;
    Object? error;
    try {
      result = await UpdateService().checkForUpdate();
    } catch (e) {
      error = e;
    }

    if (!context.mounted) return;
    Navigator.of(context, rootNavigator: true).pop();

    if (error != null || result == null) {
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(ui(ctx, "检查更新失败")),
          content: Text(ui(ctx, "无法连接到 GitHub Releases：\n{0}", [error])),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: Text(ui(ctx, "关闭")),
            ),
            FilledButton(
              onPressed: () {
                Navigator.of(ctx).pop();
                _checkForUpdates(context, ref);
              },
              child: Text(ui(ctx, "重试")),
            ),
          ],
        ),
      );
      return;
    }

    await showUpdateResult(context, ref, result);
  }

  Future<void> showUpdateResult(
    BuildContext context,
    WidgetRef ref,
    UpdateCheckResult r,
  ) async {
    final downloadUrl = r.recommendedAsset?.downloadUrl ?? r.releaseUrl;
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(
          r.hasUpdate
              ? ui(ctx, "发现新版本 v{0}", [r.latestVersion])
              : ui(ctx, "已是最新版本"),
        ),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(ui(ctx, "当前版本：v{0}", [r.currentVersion])),
              Text(ui(ctx, "最新版本：v{0}", [r.latestVersion])),
              if (r.hasUpdate && r.recommendedAsset != null) ...[
                const SizedBox(height: 8),
                Text(
                  ui(ctx, "适配安装包：{0}{1}", [
                    r.recommendedAsset!.name,
                    r.recommendedAsset!.formattedSize.isNotEmpty
                        ? ' (${r.recommendedAsset!.formattedSize})'
                        : '',
                  ]),
                  style: Theme.of(ctx).textTheme.bodySmall,
                ),
              ],
              if (r.releaseNotes.isNotEmpty) ...[
                const SizedBox(height: 12),
                Text(
                  ui(ctx, "更新说明"),
                  style: Theme.of(ctx).textTheme.labelLarge,
                ),
                const SizedBox(height: 4),
                Text(r.releaseNotes, style: Theme.of(ctx).textTheme.bodySmall),
              ],
            ],
          ),
        ),
        actions: r.hasUpdate
            ? [
                TextButton(
                  onPressed: () {
                    ref
                        .read(appThemeProvider.notifier)
                        .dismissUpdateAlerts(r.latestVersion);
                    Navigator.of(ctx).pop();
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(
                        content: Text(ui(context, "已关闭自动更新提示，可随时在设置中手动检查")),
                      ),
                    );
                  },
                  child: Text(ui(ctx, "不再显示")),
                ),
                TextButton(
                  onPressed: () => Navigator.of(ctx).pop(),
                  child: Text(ui(ctx, "暂不更新")),
                ),
                TextButton(
                  onPressed: () async {
                    await Clipboard.setData(ClipboardData(text: downloadUrl));
                    if (ctx.mounted) {
                      Navigator.of(ctx).pop();
                      ScaffoldMessenger.of(context).showSnackBar(
                        SnackBar(content: Text(ui(ctx, "已复制下载链接"))),
                      );
                    }
                  },
                  child: Text(ui(ctx, "复制链接")),
                ),
                FilledButton(
                  onPressed: () {
                    Navigator.of(ctx).pop();
                    if (r.recommendedAsset != null) {
                      _downloadAndPromptInstall(
                        context,
                        ref,
                        r.recommendedAsset!,
                      );
                    } else {
                      _openExternalUrl(context, ref, downloadUrl);
                    }
                  },
                  child: Text(ui(ctx, "下载安装包")),
                ),
              ]
            : [
                FilledButton(
                  onPressed: () => Navigator.of(ctx).pop(),
                  child: Text(ui(ctx, "知道了")),
                ),
              ],
      ),
    );
  }
}
