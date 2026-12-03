import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import '../../core/l10n/app_strings.dart';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import '../../core/importers/general_importer_exporter.dart';
import '../../core/importers/keepass/kdbx_importer.dart';
import '../../core/importers/onepassword/onepux_importer.dart';
import '../../core/state/vault_providers.dart';
import '../sic_import/sic_import_wizard_screen.dart';

class ImportExportScreen extends ConsumerStatefulWidget {
  const ImportExportScreen({super.key, this.autoOpenLocalRestore = false});

  final bool autoOpenLocalRestore;

  @override
  ConsumerState<ImportExportScreen> createState() => _ImportExportScreenState();
}

class _ImportExportScreenState extends ConsumerState<ImportExportScreen> {
  bool _busy = false;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    if (widget.autoOpenLocalRestore) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted && !_busy) {
          _restoreEncryptedBackup();
        }
      });
    }
  }

  Future<void> _createEncryptedBackup({bool includeAppData = false}) async {
    final pwd = await _promptPassword(
      includeAppData
          ? ui(context, "设置完整软件备份密码（至少 8 位）")
          : ui(context, "设置密码库备份密码（至少 8 位）"),
    );
    if (pwd == null || pwd.length < 8) return;

    setState(() => _busy = true);
    try {
      final appData = includeAppData
          ? await ref.read(appThemeProvider.notifier).exportAppBackupData()
          : null;
      final bytes = await ref
          .read(generalImporterExporterProvider)
          .createEncryptedBackup(backupPassword: pwd, appData: appData);
      final ts = DateTime.now().millisecondsSinceEpoch;
      final saved = await FilePicker.saveFile(
        fileName: includeAppData
            ? 'safecode_full_backup_$ts.safecode.bak'
            : 'safecode_vault_backup_$ts.safecode.bak',
        bytes: bytes,
      );
      if (mounted) {
        setState(() {
          _busy = false;
          if (saved != null) {
            _statusMessage = includeAppData
                ? ui(context, "已保存完整软件数据本地备份（含密码库、云同步与设置）")
                : ui(context, "已保存密码库本地加密备份");
          }
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = ui(context, "备份失败: {0}", [e]);
        });
      }
    }
  }

  Future<void> _restoreEncryptedBackup() async {
    setState(() => _busy = true);
    try {
      final files = await FilePicker.pickFiles(type: FileType.any);
      if (files.isEmpty || !mounted) return;
      final bytesBuilder = BytesBuilder(copy: false);
      await for (final chunk in files.first.readAsByteStream()) {
        if (chunk.length >
            GeneralImporterExporter.maxEncryptedBackupBytes -
                bytesBuilder.length) {
          throw FormatException(ui(context, "备份文件超过 256 MB"));
        }
        bytesBuilder.add(chunk);
      }
      final bytes = bytesBuilder.takeBytes();
      final envelope = jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>;
      final magic = envelope['magic'];
      if (!mounted) return;
      final legacyAuto = magic == 'SAFECODE_AUTOBACKUP_V1';
      final pwd = legacyAuto
          ? ''
          : await _promptPassword(
              magic == 'SAFECODE_AUTOBACKUP_V2'
                  ? ui(context, "输入生成自动备份时的主密码")
                  : ui(context, "输入备份解密密码"),
            );
      if (pwd == null || (!legacyAuto && pwd.isEmpty) || !mounted) return;
      final target = ref.read(vaultRepositoryProvider).defaultVault;
      if (target == null) return;
      var restoredAppData = false;
      final count = await ref
          .read(generalImporterExporterProvider)
          .restoreEncryptedBackup(
            backupBytes: bytes,
            backupPassword: pwd,
            targetVaultId: target.id,
            onRestoreAppData: (appData) async {
              await ref
                  .read(appThemeProvider.notifier)
                  .importAppBackupData(appData);
              restoredAppData = true;
            },
          );
      if (!mounted) return;
      ref.read(vaultSessionProvider.notifier).refreshAll();
      final legacy =
          legacyAuto || (magic == 'SAFECODE_BAK' && envelope['version'] == 2);
      setState(() {
        _statusMessage = legacy
            ? ui(context, "已恢复 {0} 条记录。旧版备份不含附件文件或保险库结构。", [count])
            : restoredAppData
            ? ui(context, "已恢复 {0} 条记录，并还原云同步配置与软件设置", [count])
            : ui(context, "已恢复 {0} 条记录以及备份中的保险库和文件夹", [count]);
      });
    } catch (e) {
      if (mounted) {
        setState(() {
          _statusMessage = ui(context, "恢复失败: {0}", [e]);
        });
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _exportLatestAutoBackup() async {
    setState(() => _busy = true);
    try {
      final file = await ref.read(vaultRepositoryProvider).latestAutoBackup();
      if (file == null) {
        if (mounted) setState(() => _statusMessage = ui(context, "还没有自动备份"));
        return;
      }
      final bytes = await file.readAsBytes();
      if (!mounted) return;
      final saved = await FilePicker.saveFile(
        fileName: p.basename(file.path),
        bytes: bytes,
      );
      if (mounted && saved != null) {
        setState(() => _statusMessage = ui(context, "已导出最近的自动备份"));
      }
    } catch (e) {
      if (mounted) {
        setState(() => _statusMessage = ui(context, "导出失败: {0}", [e]));
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _runGeneralImport(GeneralImportSource source) async {
    final files = await FilePicker.pickFiles(type: FileType.any);
    if (files.isEmpty) return;
    final file = files.first;
    final bytes = await file.readAsBytes();

    final vaults = ref.read(vaultSessionProvider).vaults;
    if (vaults.isEmpty) return;

    setState(() => _busy = true);
    try {
      final items = ref
          .read(generalImporterExporterProvider)
          .parseGeneralImport(
            source: source,
            content: utf8.decode(bytes),
            targetVaultId: vaults.first.id,
          );
      final count = await ref
          .read(vaultRepositoryProvider)
          .importBatchAtomically(
            vaultId: vaults.first.id,
            entries: items
                .map(
                  (i) => (
                    item: i,
                    rawAttachments:
                        const <
                          ({String fileName, String mimeType, Uint8List bytes})
                        >[],
                  ),
                )
                .toList(),
          );
      ref.read(vaultSessionProvider.notifier).refreshAll();
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = ui(context, "从 {0} 成功导入 {1} 条记录", [
            source.label,
            count,
          ]);
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = ui(context, "导入失败: {0}", [e]);
        });
      }
    }
  }

  Future<void> _exportPlaintext(GeneralImportSource format) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Row(
          children: [
            Icon(Icons.warning_rounded, color: Theme.of(ctx).colorScheme.error),
            const SizedBox(width: 8),
            Text(ui(ctx, "高风险：明文导出警告")),
          ],
        ),
        content: Text(
          ui(
            ctx,
            "即将以「{0}」格式明文导出全部条目。\n\n明文导出会将所有账号和密码以未加密形式写入文件，任何能读取该文件的应用或人员均可直接查看您的全部凭据。强烈建议优先使用加密备份 (.safecode.bak)。\n\n确认继续需要重新验证主密码。",
            [format.label],
          ),
        ),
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
            child: Text(ui(ctx, "了解风险并继续")),
          ),
        ],
      ),
    );
    if (!mounted || confirmed != true) return;

    // 强制二次身份验证
    final masterPwd = await _promptPassword(ui(context, "请重新输入主密码以验证身份"));
    if (!mounted || masterPwd == null || masterPwd.isEmpty) return;

    setState(() => _busy = true);
    try {
      await ref.read(vaultRepositoryProvider).unlock(masterPwd);
      final svc = ref.read(generalImporterExporterProvider);
      final text = svc.exportByFormat(format: format);
      final dir = await getApplicationDocumentsDirectory();
      final ts = DateTime.now().millisecondsSinceEpoch;
      final outFile = File(
        p.join(
          dir.path,
          'safecode_${format.exportSlug}_$ts.${format.fileExtension}',
        ),
      );
      await outFile.writeAsString(text, flush: true);
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = ui(context, "已按「{0}」导出明文文件（请使用后立即彻底删除）：{1}", [
            format.label,
            outFile.path,
          ]);
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = ui(context, "身份验证失败或导出异常: {0}", [e]);
        });
      }
    }
  }

  Future<String?> _promptPassword(String title) async {
    final ctrl = TextEditingController();
    final res = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(title),
        content: TextField(
          controller: ctrl,
          obscureText: true,
          decoration: const InputDecoration(border: OutlineInputBorder()),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: Text(ui(ctx, "取消")),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(ctrl.text),
            child: Text(ui(ctx, "确认")),
          ),
        ],
      ),
    );
    ctrl.dispose();
    return res;
  }

  Future<void> _importKdbxFile() async {
    final files = await FilePicker.pickFiles(type: FileType.any);
    if (files.isEmpty || !mounted) return;
    final kdbxBytes = await files.first.readAsBytes();
    if (!mounted) return;

    final pwdCtrl = TextEditingController();
    Uint8List? keyFileBytes;
    String? keyFileName;
    final proceed = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          title: Text(ui(ctx, "解密 KeePass (.kdbx) 数据库")),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              TextField(
                controller: pwdCtrl,
                obscureText: true,
                decoration: InputDecoration(
                  labelText: ui(ctx, "数据库主密码（若仅使用密钥文件可留空）"),
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              OutlinedButton.icon(
                icon: const Icon(Icons.key_rounded, size: 18),
                label: Text(
                  keyFileName == null
                      ? ui(ctx, "可选：选择密钥文件 (.key / .keyx)")
                      : ui(ctx, "已选密钥文件：{0}", [keyFileName]),
                ),
                onPressed: () async {
                  final picked = await FilePicker.pickFiles(type: FileType.any);
                  if (picked.isNotEmpty) {
                    final kb = await picked.first.readAsBytes();
                    setDialogState(() {
                      keyFileBytes = kb;
                      keyFileName = picked.first.name;
                    });
                  }
                },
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
              child: Text(ui(ctx, "解密并预览")),
            ),
          ],
        ),
      ),
    );
    final password = pwdCtrl.text;
    pwdCtrl.dispose();
    if (proceed != true || !mounted) return;

    setState(() => _busy = true);
    try {
      final parsed = await KdbxImporter.parseBytes(
        fileBytes: kdbxBytes,
        masterPassword: password,
        keyFileBytes: keyFileBytes,
      );
      if (!mounted) return;
      setState(() => _busy = false);

      var skipDuplicates = true;
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => StatefulBuilder(
          builder: (ctx, setDialogState) => AlertDialog(
            title: Text(ui(ctx, "导入预览 · {0}", [parsed.databaseName])),
            content: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  ui(ctx, "格式版本：KDBX {0}.{1}", [
                    parsed.majorVersion,
                    parsed.minorVersion,
                  ]),
                ),
                Text(ui(ctx, "嵌套分组：{0} 个", [parsed.folders.length])),
                Text(ui(ctx, "凭据条目：{0} 条", [parsed.entries.length])),
                Text(ui(ctx, "二进制附件：{0} 个", [parsed.totalAttachments])),
                const SizedBox(height: 12),
                CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(ui(ctx, "跳过已导入过的重复条目")),
                  value: skipDuplicates,
                  onChanged: (v) =>
                      setDialogState(() => skipDuplicates = v ?? true),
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
                child: Text(ui(ctx, "开始无损导入")),
              ),
            ],
          ),
        ),
      );
      if (confirm != true || !mounted) return;

      final targetVault = ref.read(vaultRepositoryProvider).defaultVault;
      if (targetVault == null) return;
      setState(() => _busy = true);
      final report = await KdbxImporter(ref.read(vaultRepositoryProvider))
          .executeImport(
            database: parsed,
            targetVaultId: targetVault.id,
            skipDuplicates: skipDuplicates,
          );
      ref.read(vaultSessionProvider.notifier).refreshAll();
      ref.read(autoSyncProvider.notifier).scheduleDebouncedSync();
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = ui(
            context,
            "KeePass (.kdbx) 导入完成：新建 {0} 个分组，导入 {1} 条记录与 {2} 个附件（跳过 {3} 条重复）",
            [
              report.foldersCreated,
              report.itemsImported,
              report.attachmentsImported,
              report.itemsSkipped,
            ],
          );
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = ui(context, "KeePass (.kdbx) 导入失败：{0}", [e]);
        });
      }
    }
  }

  Future<void> _importOnePuxFile() async {
    final files = await FilePicker.pickFiles(type: FileType.any);
    if (files.isEmpty || !mounted) return;
    setState(() => _busy = true);
    try {
      final bytes = await files.first.readAsBytes();
      final parsed = OnePuxImporter.parseBytes(bytes);
      if (!mounted) return;
      setState(() => _busy = false);

      var preserveVaults = true;
      var skipDuplicates = true;
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => StatefulBuilder(
          builder: (ctx, setDialogState) => AlertDialog(
            title: Text(ui(ctx, "导入预览 · 1Password (.1pux)")),
            content: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  ui(ctx, "检测到保险库：{0} 个（{1}）", [
                    parsed.vaultNames.length,
                    parsed.vaultNames.join('、'),
                  ]),
                ),
                Text(ui(ctx, "凭据条目：{0} 条", [parsed.items.length])),
                Text(ui(ctx, "附件文件：{0} 个", [parsed.totalAttachments])),
                const SizedBox(height: 12),
                CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(ui(ctx, "按原名称自动创建保险库")),
                  value: preserveVaults,
                  onChanged: (v) =>
                      setDialogState(() => preserveVaults = v ?? true),
                ),
                CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(ui(ctx, "跳过已导入过的重复条目")),
                  value: skipDuplicates,
                  onChanged: (v) =>
                      setDialogState(() => skipDuplicates = v ?? true),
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
                child: Text(ui(ctx, "开始无损导入")),
              ),
            ],
          ),
        ),
      );
      if (confirm != true || !mounted) return;

      final targetVault = ref.read(vaultRepositoryProvider).defaultVault;
      if (targetVault == null) return;
      setState(() => _busy = true);
      final report = await OnePuxImporter(ref.read(vaultRepositoryProvider))
          .executeImport(
            archive: parsed,
            fallbackVaultId: targetVault.id,
            preserveVaults: preserveVaults,
            skipDuplicates: skipDuplicates,
          );
      ref.read(vaultSessionProvider.notifier).refreshAll();
      ref.read(autoSyncProvider.notifier).scheduleDebouncedSync();
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = ui(
            context,
            "1Password (.1pux) 导入完成：新建 {0} 个保险库，导入 {1} 条记录与 {2} 个附件（跳过 {3} 条重复）",
            [
              report.vaultsCreated,
              report.itemsImported,
              report.attachmentsImported,
              report.itemsSkipped,
            ],
          );
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = ui(context, "1Password (.1pux) 导入失败：{0}", [e]);
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(title: Text(ui(context, "数据导入、导出与备份"))),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_busy) const LinearProgressIndicator(),
          if (_statusMessage != null)
            Card(
              color: theme.colorScheme.secondaryContainer,
              child: Padding(
                padding: const EdgeInsets.all(12),
                child: Text(_statusMessage!),
              ),
            ),
          const SizedBox(height: 8),
          Text(
            ui(context, "无损原生格式迁移（含附件与目录结构）"),
            style: theme.textTheme.titleMedium,
          ),
          const SizedBox(height: 8),
          Card(
            elevation: 0,
            color: theme.colorScheme.primaryContainer.withValues(alpha: 0.45),
            child: Column(
              children: [
                ListTile(
                  leading: const Icon(Icons.enhanced_encryption_rounded),
                  title: Text(ui(context, "SafeInCloud 原生加密备份导入")),
                  subtitle: Text(
                    ui(context, "直接本地解密 SafeInCloud.db / XML / CSV，无需明文转换"),
                  ),
                  trailing: const Icon(Icons.chevron_right_rounded),
                  onTap: () {
                    Navigator.of(context).push(
                      MaterialPageRoute<void>(
                        builder: (_) => const SicImportWizardScreen(),
                      ),
                    );
                  },
                ),
                const Divider(height: 1),
                ListTile(
                  leading: const Icon(Icons.vpn_key_rounded),
                  title: Text(ui(context, "KeePass 原生数据库导入 (.kdbx)")),
                  subtitle: Text(
                    ui(context, "支持 KDBX 3.1 / 4.x、密钥文件、嵌套分组、TOTP 与附件"),
                  ),
                  trailing: const Icon(Icons.chevron_right_rounded),
                  onTap: _busy ? null : _importKdbxFile,
                ),
                const Divider(height: 1),
                ListTile(
                  leading: const Icon(Icons.inventory_2_rounded),
                  title: Text(ui(context, "1Password 原生导出包导入 (.1pux)")),
                  subtitle: Text(
                    ui(context, "无损还原多保险库、登录/银行卡/身份、TOTP 与 files/ 附件"),
                  ),
                  trailing: const Icon(Icons.chevron_right_rounded),
                  onTap: _busy ? null : _importOnePuxFile,
                ),
              ],
            ),
          ),
          const SizedBox(height: 20),
          Text(
            ui(context, "本地加密备份与恢复（推荐）"),
            style: theme.textTheme.titleMedium,
          ),
          const SizedBox(height: 8),
          ListTile(
            leading: const Icon(Icons.backup_rounded),
            title: Text(ui(context, "本地备份密码库 (.safecode.bak)")),
            subtitle: Text(
              ui(context, "仅加密备份全部保险库、文件夹、密码条目与附件（Argon2id + XChaCha20）"),
            ),
            onTap: _busy ? null : () => _createEncryptedBackup(includeAppData: false),
          ),
          ListTile(
            leading: const Icon(Icons.settings_backup_restore_rounded),
            title: Text(ui(context, "本地备份完整软件数据 (.safecode.bak)")),
            subtitle: Text(
              ui(context, "加密备份密码库 + 云同步配置 + 全部软件设置与外观偏好"),
            ),
            onTap: _busy ? null : () => _createEncryptedBackup(includeAppData: true),
          ),
          ListTile(
            leading: const Icon(Icons.restore_rounded),
            title: Text(ui(context, "从本地加密备份恢复")),
            subtitle: Text(
              ui(context, "自动识别密码库备份、完整软件数据备份与自动备份（.safecode.bak / .scbak）"),
            ),
            onTap: _busy ? null : _restoreEncryptedBackup,
          ),
          ListTile(
            leading: const Icon(Icons.download_rounded),
            title: Text(ui(context, "导出最近的自动备份")),
            subtitle: Text(
              ui(context, "自动备份保存在本机 SafeCodeAutoBackups 目录（仅含密码库，最多保留 5 份）"),
            ),
            onTap: _busy ? null : _exportLatestAutoBackup,
          ),
          const Divider(height: 28),
          Text(
            ui(context, "从其他密码管理器与浏览器导入"),
            style: theme.textTheme.titleMedium,
          ),
          const SizedBox(height: 8),
          for (final src in GeneralImportSource.values)
            ListTile(
              dense: true,
              leading: const Icon(Icons.file_upload_outlined),
              title: Text(ui(context, src.label)),
              onTap: _busy ? null : () => _runGeneralImport(src),
            ),
          const Divider(height: 28),
          Text(
            ui(context, "明文导出（与导入格式一致 · 高风险，需二次认证）"),
            style: theme.textTheme.titleMedium?.copyWith(
              color: theme.colorScheme.error,
            ),
          ),
          const SizedBox(height: 8),
          for (final fmt in GeneralImportSource.values)
            ListTile(
              dense: true,
              leading: Icon(
                Icons.file_download_outlined,
                color: theme.colorScheme.error,
              ),
              title: Text(ui(context, "导出 {0}", [ui(context, fmt.label)])),
              subtitle: Text('.${fmt.fileExtension}'),
              onTap: _busy ? null : () => _exportPlaintext(fmt),
            ),
        ],
      ),
    );
  }
}
