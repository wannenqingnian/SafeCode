import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import '../../core/importers/general_importer_exporter.dart';
import '../../core/state/vault_providers.dart';
import '../sic_import/sic_import_wizard_screen.dart';

class ImportExportScreen extends ConsumerStatefulWidget {
  const ImportExportScreen({super.key});

  @override
  ConsumerState<ImportExportScreen> createState() => _ImportExportScreenState();
}

class _ImportExportScreenState extends ConsumerState<ImportExportScreen> {
  bool _busy = false;
  String? _statusMessage;

  Future<void> _createEncryptedBackup() async {
    final pwd = await _promptPassword('设置加密备份密码（至少 8 位）');
    if (pwd == null || pwd.length < 8) return;

    setState(() => _busy = true);
    try {
      final bytes = await ref
          .read(generalImporterExporterProvider)
          .createEncryptedBackup(backupPassword: pwd);
      final dir = await getApplicationDocumentsDirectory();
      final ts = DateTime.now().millisecondsSinceEpoch;
      final outFile = File(p.join(dir.path, 'safecode_backup_$ts.safecode.bak'));
      await outFile.writeAsBytes(bytes, flush: true);
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = '已生成加密备份：${outFile.path}';
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = '备份失败: $e';
        });
      }
    }
  }

  Future<void> _restoreEncryptedBackup() async {
    final files = await FilePicker.pickFiles(type: FileType.any);
    if (files.isEmpty) return;
    final file = files.first;
    final bytes = await file.readAsBytes();

    final pwd = await _promptPassword('输入备份解密密码');
    if (pwd == null || pwd.isEmpty) return;

    final vaults = ref.read(vaultSessionProvider).vaults;
    if (vaults.isEmpty) return;

    setState(() => _busy = true);
    try {
      final count = await ref
          .read(generalImporterExporterProvider)
          .restoreEncryptedBackup(
            backupBytes: bytes,
            backupPassword: pwd,
            targetVaultId: vaults.first.id,
          );
      ref.read(vaultSessionProvider.notifier).refreshAll();
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = '已从加密备份成功恢复 $count 条记录';
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = '恢复失败: $e';
        });
      }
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
      final items = ref.read(generalImporterExporterProvider).parseGeneralImport(
            source: source,
            content: utf8.decode(bytes),
            targetVaultId: vaults.first.id,
          );
      final count = await ref.read(vaultRepositoryProvider).importBatchAtomically(
            vaultId: vaults.first.id,
            entries: items
                .map((i) => (
                      item: i,
                      rawAttachments: const <({
                        String fileName,
                        String mimeType,
                        Uint8List bytes,
                      })>[],
                    ))
                .toList(),
          );
      ref.read(vaultSessionProvider.notifier).refreshAll();
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = '从 ${source.label} 成功导入 $count 条记录';
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = '导入失败: $e';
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
            const Text('高风险：明文导出警告'),
          ],
        ),
        content: Text(
          '即将以「${format.label}」格式明文导出全部条目。\n\n'
          '明文导出会将所有账号和密码以未加密形式写入文件，任何能读取该文件的应用或人员均可直接查看您的全部凭据。'
          '强烈建议优先使用加密备份 (.safecode.bak)。\n\n确认继续需要重新验证主密码。',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('取消'),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(ctx).colorScheme.error,
            ),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('了解风险并继续'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;

    // 强制二次身份验证
    final masterPwd = await _promptPassword('请重新输入主密码以验证身份');
    if (masterPwd == null || masterPwd.isEmpty) return;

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
          _statusMessage =
              '已按「${format.label}」导出明文文件（请使用后立即彻底删除）：${outFile.path}';
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _statusMessage = '身份验证失败或导出异常: $e';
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
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(ctrl.text),
            child: const Text('确认'),
          ),
        ],
      ),
    );
    ctrl.dispose();
    return res;
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(title: const Text('数据导入、导出与备份')),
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
          Text('SafeInCloud 专属迁移', style: theme.textTheme.titleMedium),
          const SizedBox(height: 8),
          Card(
            elevation: 0,
            color: theme.colorScheme.primaryContainer.withValues(alpha: 0.45),
            child: ListTile(
              leading: const Icon(Icons.enhanced_encryption_rounded),
              title: const Text('SafeInCloud 原生加密备份导入'),
              subtitle: const Text('直接本地解密 SafeInCloud.db / XML / CSV，无需明文转换'),
              trailing: const Icon(Icons.chevron_right_rounded),
              onTap: () {
                Navigator.of(context).push(
                  MaterialPageRoute<void>(
                    builder: (_) => const SicImportWizardScreen(),
                  ),
                );
              },
            ),
          ),
          const SizedBox(height: 20),
          Text('本地加密备份与恢复（推荐）', style: theme.textTheme.titleMedium),
          const SizedBox(height: 8),
          ListTile(
            leading: const Icon(Icons.backup_rounded),
            title: const Text('创建本地加密备份 (.safecode.bak)'),
            subtitle: const Text('Argon2id + XChaCha20-Poly1305 端到端加密'),
            onTap: _busy ? null : _createEncryptedBackup,
          ),
          ListTile(
            leading: const Icon(Icons.restore_rounded),
            title: const Text('从本地加密备份恢复'),
            onTap: _busy ? null : _restoreEncryptedBackup,
          ),
          const Divider(height: 28),
          Text('从其他密码管理器与浏览器导入', style: theme.textTheme.titleMedium),
          const SizedBox(height: 8),
          for (final src in GeneralImportSource.values)
            ListTile(
              dense: true,
              leading: const Icon(Icons.file_upload_outlined),
              title: Text(src.label),
              onTap: _busy ? null : () => _runGeneralImport(src),
            ),
          const Divider(height: 28),
          Text('明文导出（与导入格式一致 · 高风险，需二次认证）',
              style: theme.textTheme.titleMedium
                  ?.copyWith(color: theme.colorScheme.error)),
          const SizedBox(height: 8),
          for (final fmt in GeneralImportSource.values)
            ListTile(
              dense: true,
              leading: Icon(Icons.file_download_outlined,
                  color: theme.colorScheme.error),
              title: Text('导出 ${fmt.label}'),
              subtitle: Text('.${fmt.fileExtension}'),
              onTap: _busy ? null : () => _exportPlaintext(fmt),
            ),
        ],
      ),
    );
  }
}
