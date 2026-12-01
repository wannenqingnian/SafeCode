import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import '../../core/l10n/app_strings.dart';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/importers/safeincloud/sic_models.dart';
import '../../core/state/vault_providers.dart';
import '../../core/vault/vault_repository.dart';

/// SafeInCloud 原生加密备份 (.db / XML / CSV) 5 步安全迁移向导
class SicImportWizardScreen extends ConsumerStatefulWidget {
  const SicImportWizardScreen({super.key});

  @override
  ConsumerState<SicImportWizardScreen> createState() =>
      _SicImportWizardScreenState();
}

class _SicImportWizardScreenState extends ConsumerState<SicImportWizardScreen> {
  int _step = 0; // 0:选文件, 1:输密码解密, 2:预览与冲突策略, 3:执行中, 4:迁移报告

  String? _fileName;
  Uint8List? _fileBytes;
  SicDetectedHeader? _header;

  final _passwordController = TextEditingController();
  bool _obscurePassword = true;
  bool _decrypting = false;
  String? _errorText;
  String? _fallbackHint;

  SicParsedDatabase? _parsed;
  final Set<String> _selectedUuids = {};
  String? _targetVaultId;
  DuplicateStrategy _duplicateStrategy = DuplicateStrategy.skip;
  Map<String, dynamic> _duplicates = {};

  int _progressDone = 0;
  int _progressTotal = 0;
  bool _cancelRequested = false;

  SicMigrationReport? _report;

  @override
  void dispose() {
    _passwordController.dispose();
    super.dispose();
  }

  Future<void> _pickFile() async {
    setState(() {
      _errorText = null;
      _fallbackHint = null;
    });
    final files = await FilePicker.pickFiles(type: FileType.any);
    if (files.isEmpty) return;

    final file = files.first;
    final bytes = await file.readAsBytes();

    final header = ref
        .read(sicImporterProvider)
        .inspectFile(bytes, fileName: file.name);
    setState(() {
      _fileName = file.name;
      _fileBytes = bytes;
      _header = header;
    });
  }

  Future<void> _decryptAndParse() async {
    if (_fileBytes == null || _header == null) return;
    setState(() {
      _decrypting = true;
      _errorText = null;
      _fallbackHint = null;
    });

    try {
      final parsed = await ref
          .read(sicImporterProvider)
          .parseFile(
            bytes: _fileBytes!,
            fileName: _fileName,
            masterPassword: _header!.format == SicFileFormat.nativeDb
                ? _passwordController.text
                : null,
          );
      _passwordController.clear();

      final vaults = ref.read(vaultSessionProvider).vaults;
      final defaultVaultId = vaults.isNotEmpty ? vaults.first.id : null;
      final selected = parsed.cards
          .where((c) => !c.isDeleted && !c.isTemplate)
          .map((c) => c.sourceUuid)
          .toSet();
      final dups = defaultVaultId == null
          ? <String, dynamic>{}
          : ref
                .read(sicImporterProvider)
                .detectDuplicates(
                  targetVaultId: defaultVaultId,
                  cards: parsed.cards,
                );

      if (mounted) {
        setState(() {
          _parsed = parsed;
          _targetVaultId = defaultVaultId;
          _selectedUuids
            ..clear()
            ..addAll(selected);
          _duplicates = dups;
          _decrypting = false;
          _step = 2;
        });
      }
    } on SicImportException catch (e) {
      if (mounted) {
        setState(() {
          _errorText = e.message;
          _fallbackHint = e.fallbackHint;
          _decrypting = false;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _errorText = ui(context, "解析失败: {0}", [e]);
          _decrypting = false;
        });
      }
    }
  }

  Future<void> _executeImport() async {
    if (_parsed == null || _targetVaultId == null) return;
    setState(() {
      _step = 3;
      _cancelRequested = false;
      _progressDone = 0;
      _progressTotal = _selectedUuids.length;
      _errorText = null;
    });

    try {
      final report = await ref
          .read(sicImporterProvider)
          .executeImport(
            targetVaultId: _targetVaultId!,
            parsed: _parsed!,
            selectedSourceUuids: _selectedUuids,
            duplicateStrategy: _duplicateStrategy,
            isCancelled: () => _cancelRequested,
            onProgress: (done, total) {
              if (mounted) {
                setState(() {
                  _progressDone = done;
                  _progressTotal = total;
                });
              }
            },
          );
      ref.read(vaultSessionProvider.notifier).refreshAll();
      if (mounted) {
        setState(() {
          _report = report;
          _step = 4;
        });
      }
    } on ImportCancelledException {
      if (mounted) {
        setState(() {
          _step = 2;
          _errorText = ui(context, "导入已取消，所有变更已原子回滚，原保险库不受影响。");
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _step = 2;
          _errorText = ui(context, "导入失败并已回滚: {0}", [e]);
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final vaults = ref.watch(vaultSessionProvider).vaults;
    final theme = Theme.of(context);

    return Scaffold(
      appBar: AppBar(title: Text(ui(context, "SafeInCloud 原生备份导入"))),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: switch (_step) {
          0 => _buildStepSelectFile(theme),
          1 => _buildStepDecrypt(theme),
          2 => _buildStepPreview(theme, vaults),
          3 => _buildStepRunning(theme),
          _ => _buildStepReport(theme),
        },
      ),
    );
  }

  Widget _buildStepSelectFile(ThemeData theme) {
    return ListView(
      children: [
        Card(
          elevation: 0,
          color: theme.colorScheme.primaryContainer.withValues(alpha: 0.4),
          child: ListTile(
            leading: Icon(Icons.security_rounded),
            title: Text(ui(context, "全程本地零知识解密")),
            subtitle: Text(
              ui(
                context,
                "支持直接导入 SafeInCloud.db、SafeInCloud(name).db、XML 与 CSV。原始文件只读不修改，主密码与明文绝不上传、不落地临时文件。",
              ),
            ),
          ),
        ),
        const SizedBox(height: 16),
        OutlinedButton.icon(
          onPressed: _pickFile,
          icon: const Icon(Icons.folder_open_rounded),
          label: Text(
            _fileName ?? ui(context, "选择 SafeInCloud 备份文件 (.db / .xml / .csv)"),
          ),
        ),
        if (_header != null) ...[
          const SizedBox(height: 16),
          Card(
            elevation: 0,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(14),
              side: BorderSide(color: theme.colorScheme.outlineVariant),
            ),
            child: ListTile(
              leading: Icon(
                _header!.isVerifiedVersion
                    ? Icons.check_circle_rounded
                    : Icons.warning_amber_rounded,
                color: _header!.isVerifiedVersion
                    ? Colors.green
                    : theme.colorScheme.error,
              ),
              title: Text(_fileName ?? ''),
              subtitle: Text(_header!.description),
            ),
          ),
        ],
        if (_errorText != null) ...[
          const SizedBox(height: 12),
          Text(_errorText!, style: TextStyle(color: theme.colorScheme.error)),
        ],
        const SizedBox(height: 24),
        FilledButton(
          onPressed: _header == null || _header!.format == SicFileFormat.unknown
              ? null
              : () {
                  if (_header!.format == SicFileFormat.nativeDb) {
                    setState(() => _step = 1);
                  } else {
                    _decryptAndParse();
                  }
                },
          child: Text(ui(context, "下一步")),
        ),
      ],
    );
  }

  Widget _buildStepDecrypt(ThemeData theme) {
    return ListView(
      children: [
        Text(
          ui(context, "输入原 SafeInCloud 保险库主密码"),
          style: theme.textTheme.titleMedium,
        ),
        const SizedBox(height: 8),
        Text(
          ui(context, "密码仅用于在本地内存中解密 {0}，导入结束后立即清零，不会保存。", [_fileName]),
          style: theme.textTheme.bodySmall,
        ),
        const SizedBox(height: 16),
        TextField(
          controller: _passwordController,
          obscureText: _obscurePassword,
          onSubmitted: (_) => _decryptAndParse(),
          decoration: InputDecoration(
            labelText: ui(context, "SafeInCloud 主密码"),
            border: const OutlineInputBorder(),
            suffixIcon: IconButton(
              icon: Icon(
                _obscurePassword
                    ? Icons.visibility_rounded
                    : Icons.visibility_off_rounded,
              ),
              onPressed: () =>
                  setState(() => _obscurePassword = !_obscurePassword),
            ),
          ),
        ),
        if (_errorText != null) ...[
          const SizedBox(height: 12),
          Text(_errorText!, style: TextStyle(color: theme.colorScheme.error)),
        ],
        if (_fallbackHint != null) ...[
          const SizedBox(height: 6),
          Text(_fallbackHint!, style: theme.textTheme.bodySmall),
        ],
        const SizedBox(height: 20),
        Row(
          children: [
            OutlinedButton(
              onPressed: () => setState(() => _step = 0),
              child: Text(ui(context, "上一步")),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: FilledButton(
                onPressed: _decrypting ? null : _decryptAndParse,
                child: _decrypting
                    ? const SizedBox(
                        width: 18,
                        height: 18,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : Text(ui(context, "本地解密并预览")),
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildStepPreview(ThemeData theme, List vaults) {
    final parsed = _parsed!;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          ui(context, "解析成功：共 {0} 张卡片（已选 {1}，检测到 {2} 项重复）", [
            parsed.cards.length,
            _selectedUuids.length,
            _duplicates.length,
          ]),
          style: theme.textTheme.titleSmall,
        ),
        const SizedBox(height: 8),
        if (vaults.isNotEmpty)
          DropdownButtonFormField<String>(
            initialValue: _targetVaultId,
            decoration: InputDecoration(
              labelText: ui(context, "目标保险库"),
              border: OutlineInputBorder(),
              isDense: true,
            ),
            items: vaults
                .map<DropdownMenuItem<String>>(
                  (v) => DropdownMenuItem(
                    value: v.id as String,
                    child: Text(v.name as String),
                  ),
                )
                .toList(),
            onChanged: (v) {
              if (v == null) return;
              final dups = ref
                  .read(sicImporterProvider)
                  .detectDuplicates(targetVaultId: v, cards: parsed.cards);
              setState(() {
                _targetVaultId = v;
                _duplicates = dups;
              });
            },
          ),
        const SizedBox(height: 8),
        DropdownButtonFormField<DuplicateStrategy>(
          initialValue: _duplicateStrategy,
          decoration: InputDecoration(
            labelText: ui(context, "重复条目处理策略"),
            border: OutlineInputBorder(),
            isDense: true,
          ),
          items: DuplicateStrategy.values
              .map(
                (s) => DropdownMenuItem(
                  value: s,
                  child: Text(ui(context, s.labelZh)),
                ),
              )
              .toList(),
          onChanged: (v) {
            if (v != null) setState(() => _duplicateStrategy = v);
          },
        ),
        Row(
          children: [
            TextButton(
              onPressed: () => setState(() {
                _selectedUuids
                  ..clear()
                  ..addAll(parsed.cards.map((c) => c.sourceUuid));
              }),
              child: Text(ui(context, "全选")),
            ),
            TextButton(
              onPressed: () => setState(() => _selectedUuids.clear()),
              child: Text(ui(context, "全不选")),
            ),
          ],
        ),
        if (_errorText != null)
          Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: Text(
              _errorText!,
              style: TextStyle(color: theme.colorScheme.error),
            ),
          ),
        Expanded(
          child: ListView.builder(
            itemCount: parsed.cards.length,
            itemBuilder: (ctx, i) {
              final c = parsed.cards[i];
              final isDup = _duplicates.containsKey(c.sourceUuid);
              return CheckboxListTile(
                dense: true,
                value: _selectedUuids.contains(c.sourceUuid),
                onChanged: (v) => setState(() {
                  if (v == true) {
                    _selectedUuids.add(c.sourceUuid);
                  } else {
                    _selectedUuids.remove(c.sourceUuid);
                  }
                }),
                title: Text(c.title),
                subtitle: Text(
                  '${c.isTemplate ? ui(ctx, "[模板] ") : ""}${ui(ctx, c.itemType.labelZh)}'
                  '${c.payload.username.isNotEmpty ? " · ${c.payload.username}" : ""}'
                  '${c.attachments.isNotEmpty ? ui(ctx, " · {0}附件", [c.attachments.length]) : ""}'
                  '${c.payload.totpUri.isNotEmpty ? " · 2FA" : ""}'
                  '${isDup ? ui(ctx, " · [重复]") : ""}',
                ),
              );
            },
          ),
        ),
        FilledButton(
          onPressed: _selectedUuids.isEmpty ? null : _executeImport,
          child: Text(ui(context, "开始安全导入 ({0} 项)", [_selectedUuids.length])),
        ),
      ],
    );
  }

  Widget _buildStepRunning(ThemeData theme) {
    final ratio = _progressTotal > 0 ? _progressDone / _progressTotal : null;
    return Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          LinearProgressIndicator(value: ratio),
          const SizedBox(height: 16),
          Text(
            ui(context, "正在本地重新加密写入保险库：{0} / {1}", [
              _progressDone,
              _progressTotal,
            ]),
          ),
          const SizedBox(height: 20),
          OutlinedButton(
            onPressed: () => setState(() => _cancelRequested = true),
            child: Text(ui(context, "取消并回滚")),
          ),
        ],
      ),
    );
  }

  Widget _buildStepReport(ThemeData theme) {
    final r = _report!;
    return ListView(
      children: [
        const Icon(Icons.check_circle_rounded, color: Colors.green, size: 56),
        const SizedBox(height: 12),
        Text(
          ui(context, "迁移完成"),
          textAlign: TextAlign.center,
          style: theme.textTheme.headlineSmall,
        ),
        const SizedBox(height: 16),
        Card(
          elevation: 0,
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(ui(context, "总解析卡片：{0}", [r.totalParsed])),
                Text(ui(context, "实际写入/更新：{0}", [r.importedCount])),
                Text(ui(context, "跳过重复：{0}", [r.skippedCount])),
                Text(
                  ui(context, "覆盖：{0} · 合并：{1}", [
                    r.overwrittenCount,
                    r.mergedCount,
                  ]),
                ),
                Text(
                  ui(context, "迁移附件：{0} · TOTP：{1} · 历史密码：{2}", [
                    r.attachmentCount,
                    r.totpCount,
                    r.historyCount,
                  ]),
                ),
              ],
            ),
          ),
        ),
        if (r.preservedUnknownFields.isNotEmpty) ...[
          const SizedBox(height: 12),
          Text(
            ui(context, "已无损保留的扩展/未知字段 ({0})", [
              r.preservedUnknownFields.length,
            ]),
            style: theme.textTheme.titleSmall,
          ),
          for (final f in r.preservedUnknownFields)
            ListTile(dense: true, title: Text(f)),
        ],
        const SizedBox(height: 20),
        FilledButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(ui(context, "返回保险库")),
        ),
      ],
    );
  }
}
