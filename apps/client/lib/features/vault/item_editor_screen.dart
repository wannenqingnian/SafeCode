import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import '../../core/l10n/app_strings.dart';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:uuid/uuid.dart';

import '../../core/bridge/desktop_passkey.dart';
import '../../core/crypto/crypto_engine.dart';
import '../../core/crypto/rust_argon2_ffi.dart';
import '../../core/crypto/password_generator.dart';
import '../../core/crypto/totp_engine.dart';
import '../../core/security/android_security_service.dart';
import '../../core/state/vault_providers.dart';
import '../../core/theme/liquid_glass.dart';
import '../../core/vault/card_templates.dart';
import '../../core/vault/vault_models.dart';
import '../generator/generator_preferences.dart';
import 'totp_qr_scanner_screen.dart';
import 'passkey_qr_scanner_screen.dart';

class _EditableField {
  _EditableField({
    required this.id,
    required this.label,
    required this.fieldType,
    this.layoutKey,
    String initialValue = '',
  }) : controller = TextEditingController(text: initialValue);

  final String id;
  final String? layoutKey;
  final String label;
  final String fieldType;
  final TextEditingController controller;
  bool obscure = false;

  void dispose() => controller.dispose();
}

/// 轻量下划线风格动态字段卡片编辑器：
/// - 密码字段：支持自定义样式的密码生成器弹窗 + 5 段强度条 + 历史密码查看/恢复
/// - 账号/邮箱字段：支持一键选择最近使用的常用账号
/// - 应用程序字段：直接读取手机已安装应用列表进行真实包名绑定
class ItemEditorScreen extends ConsumerStatefulWidget {
  const ItemEditorScreen({
    super.key,
    this.existingItem,
    this.template,
    this.initialType,
    this.draft,
  });

  static Route<void> route(
    BuildContext context, {
    VaultItem? existingItem,
    CardTemplate? template,
    Map<String, dynamic>? draft,
  }) => LiquidGlassTheme.glassPageRoute(
    context,
    (_) => ItemEditorScreen(
      existingItem: existingItem,
      template: template,
      draft: draft,
    ),
  );

  final VaultItem? existingItem;
  final CardTemplate? template;
  final VaultItemType? initialType;
  final Map<String, dynamic>? draft;

  @override
  ConsumerState<ItemEditorScreen> createState() => _ItemEditorScreenState();
}

class _ItemEditorScreenState extends ConsumerState<ItemEditorScreen> {
  static const _uuid = Uuid();

  late VaultItemType _itemType;
  late IconData _headerIcon;
  String? _iconName;
  String? _colorHex;
  String? _folderId;
  bool _isFavorite = false;
  bool _allowAutofill = true;
  bool _saving = false;
  bool _showHistoryPasswords = false;
  String? _lastAutoAppTitle;
  final List<PasskeyCredential> _passkeys = [];

  late final TextEditingController _titleController;
  late final TextEditingController _notesController;
  final List<_EditableField> _fields = [];
  final List<String> _tags = [];
  late final VaultSessionNotifier _session;
  late final VoidCallback _preserveDraft;
  ModalRoute<dynamic>? _editorRoute;
  String? _targetVaultId;

  @override
  void initState() {
    super.initState();
    final existing = widget.existingItem;
    final tpl = widget.template;

    _session = ref.read(vaultSessionProvider.notifier);
    _preserveDraft = _preserveOnLock;
    _session.preserveOpenEditor = _preserveDraft;
    _targetVaultId =
        ref.read(vaultSessionProvider).activeVaultId ??
        ref.read(vaultRepositoryProvider).defaultVault?.id;

    final draft = widget.draft;
    if (draft != null) {
      _restoreDraft(draft);
      _prefetchLinkedAppIcons();
    } else if (existing != null) {
      _itemType = existing.type;
      _headerIcon = existing.type.icon;
      _iconName = existing.payload.iconName;
      _colorHex = existing.payload.colorHex;
      _folderId = existing.folderId;
      _isFavorite = existing.isFavorite;
      _allowAutofill = existing.payload.allowAutofill;
      _titleController = TextEditingController(text: existing.payload.title);
      _notesController = TextEditingController(text: existing.payload.notes);
      _tags.addAll(existing.payload.tags);
      _passkeys.addAll(existing.payload.passkeys);
      _hydrateFieldsFromPayload(existing.payload);
      _prefetchLinkedAppIcons();
    } else if (tpl != null) {
      _itemType = tpl.itemType;
      _headerIcon = tpl.icon;
      _colorHex = tpl.defaultColorHex;
      _titleController = TextEditingController();
      _notesController = TextEditingController();
      for (final f in tpl.fields) {
        _fields.add(
          _EditableField(
            id: _uuid.v4(),
            label: f.label,
            fieldType: f.fieldType,
          ),
        );
      }
    } else {
      _itemType = widget.initialType ?? VaultItemType.websiteLogin;
      _headerIcon = _itemType.icon;
      _titleController = TextEditingController();
      _notesController = TextEditingController();
      final fallback = CardTemplate.builtins.firstWhere(
        (t) => t.itemType == _itemType,
        orElse: () => CardTemplate.builtins.first,
      );
      for (final f in fallback.fields) {
        _fields.add(
          _EditableField(
            id: _uuid.v4(),
            label: f.label,
            fieldType: f.fieldType,
          ),
        );
      }
    }
    _watchDraftChanges();
  }

  /// Keeps the pop guard in sync with the edited draft so an unchanged
  /// editor can still be closed with the system back gesture.
  void _watchDraftChanges() {
    void onChanged() {
      if (mounted) setState(() {});
    }

    _titleController.addListener(onChanged);
    _notesController.addListener(onChanged);
    for (final field in _fields) {
      field.controller.addListener(onChanged);
    }
  }

  void _hydrateFieldsFromPayload(VaultItemPayload p) {
    for (final entry in p.displayFields) {
      final field = entry.field;
      _fields.add(
        _EditableField(
          id: field.id.isEmpty ? _uuid.v4() : field.id,
          layoutKey: entry.key,
          label: field.label,
          fieldType: field.fieldType,
          initialValue: field.value,
        ),
      );
    }
  }

  void _preserveOnLock() {
    if (_editorRoute?.isActive == false) return;
    ref.read(vaultRepositoryProvider).preserveEditorDraft({
      'itemId': widget.existingItem?.id,
      'templateId': widget.template?.id,
      'vaultId': _targetVaultId,
      'type': _itemType.code,
      'title': _titleController.text,
      'notes': _notesController.text,
      'icon': _iconName,
      'color': _colorHex,
      'folderId': _folderId,
      'favorite': _isFavorite,
      'autofill': _allowAutofill,
      'tags': _tags,
      'fields': [
        for (final field in _fields)
          {
            'id': field.id,
            'label': field.label,
            'type': field.fieldType,
            'value': field.controller.text,
            'layoutKey': field.layoutKey,
          },
      ],
    });
  }

  void _restoreDraft(Map<String, dynamic> draft) {
    _targetVaultId = draft['vaultId'] as String?;
    _itemType = VaultItemType.fromCode(draft['type'] as int);
    _headerIcon = _itemType.icon;
    _iconName = draft['icon'] as String?;
    _colorHex = draft['color'] as String?;
    _folderId = draft['folderId'] as String?;
    _isFavorite = draft['favorite'] as bool;
    _allowAutofill = draft['autofill'] as bool;
    _titleController = TextEditingController(text: draft['title'] as String);
    _notesController = TextEditingController(text: draft['notes'] as String);
    _tags.addAll((draft['tags'] as List).cast<String>());
    for (final field
        in (draft['fields'] as List).cast<Map<String, dynamic>>()) {
      _fields.add(
        _EditableField(
          id: field['id'] as String,
          label: field['label'] as String,
          fieldType: field['type'] as String,
          initialValue: field['value'] as String,
          layoutKey: field['layoutKey'] as String?,
        ),
      );
    }
  }

  @override
  void dispose() {
    if (identical(_session.preserveOpenEditor, _preserveDraft)) {
      _session.preserveOpenEditor = null;
    }
    _titleController.dispose();
    _notesController.dispose();
    for (final f in _fields) {
      f.dispose();
    }
    super.dispose();
  }

  Future<void> _prefetchLinkedAppIcons() async {
    final packages = _fields
        .where((field) => field.fieldType == 'app')
        .map((field) => field.controller.text);
    if (packages.isEmpty) return;
    final changed = await ref
        .read(androidSecurityProvider)
        .prefetchIconsForPackages(packages);
    if (changed && mounted) setState(() {});
  }

  static const _customField = FieldTypeSpec(
    id: 'text',
    labelZh: '自定义',
    icon: Icons.edit_outlined,
  );

  Future<void> _appendFieldOfType(FieldTypeSpec spec) async {
    var label = spec.labelZh;
    if (identical(spec, _customField)) {
      var name = '';
      final customName = await showDialog<String>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(ui(ctx, "自定义项目")),
          content: TextField(
            autofocus: true,
            decoration: InputDecoration(labelText: ui(ctx, "项目名称")),
            onChanged: (value) => name = value.trim(),
            onSubmitted: (_) {
              if (name.isNotEmpty) Navigator.of(ctx).pop(name);
            },
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: Text(ui(ctx, "取消")),
            ),
            FilledButton(
              onPressed: () {
                if (name.isNotEmpty) Navigator.of(ctx).pop(name);
              },
              child: Text(ui(ctx, "添加")),
            ),
          ],
        ),
      );
      if (!mounted || customName == null) return;
      label = customName;
    }
    final newField = _EditableField(
      id: _uuid.v4(),
      label: label,
      fieldType: spec.id,
    );
    setState(() => _fields.add(newField));
    // 若添加的是「应用程序」字段，立即弹出手机已安装应用选择器
    if (spec.id == 'app') {
      await _openInstalledAppPicker(newField);
    }
  }

  Future<void> _reorderFields() async {
    final ordered = _fields.toList();
    final saved = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          title: Text(ui(ctx, "排序项目")),
          content: SizedBox(
            width: 340,
            height: 360,
            child: ReorderableListView(
              buildDefaultDragHandles: false,
              onReorder: (from, to) => setDialogState(() {
                ordered.insert(to > from ? to - 1 : to, ordered.removeAt(from));
              }),
              children: [
                for (final (index, field) in ordered.indexed)
                  ListTile(
                    key: ObjectKey(field),
                    title: Text(
                      field.fieldType == 'text'
                          ? field.label
                          : ui(ctx, field.label),
                    ),
                    trailing: ReorderableDragStartListener(
                      index: index,
                      child: const Icon(Icons.drag_handle_rounded),
                    ),
                  ),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: Text(ui(ctx, "取消")),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(true),
              child: Text(ui(ctx, "确定")),
            ),
          ],
        ),
      ),
    );
    if (mounted && saved == true) {
      setState(
        () => _fields
          ..clear()
          ..addAll(ordered),
      );
    }
  }

  /// 扫描 2FA (TOTP) 二维码并自动填入密钥（以及可选的发行方/账号）
  Future<void> _scanTotpQr(_EditableField field) async {
    final scanned = await Navigator.of(context).push<String>(
      MaterialPageRoute<String>(builder: (_) => const TotpQrScannerScreen()),
    );
    if (scanned == null || scanned.trim().isEmpty || !mounted) return;
    final parsed = TotpConfig.tryParse(scanned);
    setState(() {
      field.controller.text = scanned.trim();
      if (parsed != null) {
        final issuer = parsed.issuer?.trim() ?? '';
        if (issuer.isNotEmpty &&
            (_titleController.text.trim().isEmpty ||
                _titleController.text.trim() == _lastAutoAppTitle)) {
          _titleController.text = issuer;
          _lastAutoAppTitle = issuer;
        }
        final account = parsed.accountName?.trim() ?? '';
        if (account.isNotEmpty) {
          final loginField = _fields
              .where(
                (f) =>
                    (f.fieldType == 'login' || f.fieldType == 'email') &&
                    f.controller.text.trim().isEmpty,
              )
              .firstOrNull;
          if (loginField != null) {
            loginField.controller.text = account;
          }
        }
      }
    });
  }

  /// 自定义样式密码生成器底部面板（可自由改长度、大小写、数字、符号、口令、PIN）
  Future<void> _openInlinePasswordGenerator(_EditableField field) async {
    final generator = ref.read(passwordGeneratorProvider);
    final store = ref.read(generatorPreferencesProvider);
    final preferences = await store.load(editor: true);
    if (!mounted) return;
    var mode = preferences.mode;
    var options = preferences.password;
    var wordCount = preferences.wordCount;
    var pinLength = preferences.pinLength;

    GeneratorPreferences currentOptions() => GeneratorPreferences(
      mode: mode,
      password: options,
      wordCount: wordCount,
      pinLength: pinLength,
    );
    String buildPwd() => currentOptions().generate(generator);
    void remember() => store.save(currentOptions(), editor: true);

    var preview = buildPwd();

    final picked = await showModalBottomSheet<String>(
      context: context,
      isScrollControlled: true,
      showDragHandle: true,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setSheetState) {
          final strength = generator.evaluateStrength(preview);
          return SafeArea(
            child: Padding(
              padding: const EdgeInsets.fromLTRB(20, 0, 20, 20),
              child: SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Text(
                      ui(ctx, "自定义生成密码"),
                      style: Theme.of(ctx).textTheme.titleMedium
                          ?.copyWith(fontWeight: FontWeight.bold),
                    ),
                    const SizedBox(height: 12),
                    SegmentedButton<GeneratorMode>(
                      segments: [
                        ButtonSegment(
                          value: GeneratorMode.password,
                          label: Text(ui(ctx, "随机密码")),
                        ),
                        ButtonSegment(
                          value: GeneratorMode.passphrase,
                          label: Text(ui(ctx, "可读口令")),
                        ),
                        ButtonSegment(
                          value: GeneratorMode.pin,
                          label: Text(ui(ctx, "PIN 码")),
                        ),
                      ],
                      selected: {mode},
                      onSelectionChanged: (s) {
                        setSheetState(() {
                          mode = s.first;
                          preview = buildPwd();
                        });
                        remember();
                      },
                    ),
                    const SizedBox(height: 12),
                    Container(
                      padding: const EdgeInsets.all(14),
                      decoration: BoxDecoration(
                        color: Theme.of(ctx)
                            .colorScheme
                            .surfaceContainerHighest,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Column(
                        children: [
                          Row(
                            children: [
                              Expanded(
                                child: SelectableText(
                                  preview,
                                  style: const TextStyle(
                                    fontFamily: 'monospace',
                                    fontSize: 18,
                                    fontWeight: FontWeight.bold,
                                  ),
                                ),
                              ),
                              IconButton(
                                tooltip: ui(ctx, "换一个"),
                                icon: const Icon(Icons.refresh_rounded),
                                onPressed: () =>
                                    setSheetState(() => preview = buildPwd()),
                              ),
                            ],
                          ),
                          const SizedBox(height: 8),
                          _FiveSegmentStrengthBar(score: strength.score),
                        ],
                      ),
                    ),
                    const SizedBox(height: 8),
                    if (mode == GeneratorMode.password) ...[
                      Row(
                        children: [
                          Text(ui(ctx, "长度: {0}", [options.length])),
                          Expanded(
                            child: Slider(
                              min: 6,
                              max: 64,
                              divisions: 58,
                              value: options.length.toDouble(),
                              onChanged: (v) => setSheetState(() {
                                options = options.copyWith(length: v.round());
                                preview = buildPwd();
                              }),
                              onChangeEnd: (_) => remember(),
                            ),
                          ),
                        ],
                      ),
                      Wrap(
                        spacing: 8,
                        runSpacing: 4,
                        children: [
                          FilterChip(
                            label: Text(ui(ctx, "A-Z 大写")),
                            selected: options.includeUppercase,
                            onSelected: (v) => setSheetState(() {
                              options = options.copyWith(includeUppercase: v);
                              preview = buildPwd();
                              remember();
                            }),
                          ),
                          FilterChip(
                            label: Text(ui(ctx, "a-z 小写")),
                            selected: options.includeLowercase,
                            onSelected: (v) => setSheetState(() {
                              options = options.copyWith(includeLowercase: v);
                              preview = buildPwd();
                              remember();
                            }),
                          ),
                          FilterChip(
                            label: Text(ui(ctx, "0-9 数字")),
                            selected: options.includeDigits,
                            onSelected: (v) => setSheetState(() {
                              options = options.copyWith(includeDigits: v);
                              preview = buildPwd();
                              remember();
                            }),
                          ),
                          FilterChip(
                            label: Text(ui(ctx, "!@# 符号")),
                            selected: options.includeSymbols,
                            onSelected: (v) => setSheetState(() {
                              options = options.copyWith(includeSymbols: v);
                              preview = buildPwd();
                              remember();
                            }),
                          ),
                          FilterChip(
                            label: Text(ui(ctx, "排除易混淆")),
                            selected: options.excludeAmbiguous,
                            onSelected: (v) => setSheetState(() {
                              options = options.copyWith(excludeAmbiguous: v);
                              preview = buildPwd();
                              remember();
                            }),
                          ),
                        ],
                      ),
                    ] else if (mode == GeneratorMode.passphrase) ...[
                      Row(
                        children: [
                          Text(ui(ctx, "词数: {0}", [wordCount])),
                          Expanded(
                            child: Slider(
                              min: 3,
                              max: 10,
                              divisions: 7,
                              value: wordCount.toDouble(),
                              onChanged: (v) => setSheetState(() {
                                wordCount = v.round();
                                preview = buildPwd();
                              }),
                              onChangeEnd: (_) => remember(),
                            ),
                          ),
                        ],
                      ),
                    ] else ...[
                      Row(
                        children: [
                          Text(ui(ctx, "PIN 位数: {0}", [pinLength])),
                          Expanded(
                            child: Slider(
                              min: 4,
                              max: 12,
                              divisions: 8,
                              value: pinLength.toDouble(),
                              onChanged: (v) => setSheetState(() {
                                pinLength = v.round();
                                preview = buildPwd();
                              }),
                              onChangeEnd: (_) => remember(),
                            ),
                          ),
                        ],
                      ),
                    ],
                    const SizedBox(height: 16),
                    FilledButton(
                      onPressed: () => Navigator.of(ctx).pop(preview),
                      child: Text(ui(ctx, "使用此密码")),
                    ),
                  ],
                ),
              ),
            ),
          );
        },
      ),
    );

    if (picked != null && mounted) {
      setState(() => field.controller.text = picked);
    }
  }

  /// 最近使用的账号/邮箱快速选择器
  Future<void> _openRecentAccountsPicker(_EditableField field) async {
    final items =
        ref.read(vaultSessionProvider).items.where((i) => !i.isDeleted).toList()
          ..sort((a, b) => b.updatedAt.compareTo(a.updatedAt));

    final recentAccounts = <String>[];
    final seen = <String>{};
    for (final item in items) {
      for (final candidate in [item.payload.username, item.payload.email]) {
        final v = candidate.trim();
        if (v.isNotEmpty && seen.add(v)) {
          recentAccounts.add(v);
        }
      }
      if (recentAccounts.length >= 20) break;
    }

    if (recentAccounts.isEmpty) {
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text(ui(context, "暂无最近使用过的账号记录"))));
      return;
    }

    final chosen = await showModalBottomSheet<String>(
      context: context,
      showDragHandle: true,
      builder: (ctx) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            ListTile(
              title: Text(
                ui(ctx, "选择最近使用的账号"),
                style: TextStyle(fontWeight: FontWeight.bold),
              ),
            ),
            Flexible(
              child: ListView.builder(
                shrinkWrap: true,
                itemCount: recentAccounts.length,
                itemBuilder: (_, i) => ListTile(
                  leading: const Icon(Icons.history_rounded, size: 20),
                  title: Text(recentAccounts[i]),
                  onTap: () => Navigator.of(ctx).pop(recentAccounts[i]),
                ),
              ),
            ),
          ],
        ),
      ),
    );

    if (chosen != null && mounted) {
      setState(() => field.controller.text = chosen);
    }
  }

  /// 手机已安装真实应用选择器（返回 应用名 + Android 包名）
  Future<void> _openInstalledAppPicker(_EditableField field) async {
    final apps = await ref.read(androidSecurityProvider).getInstalledApps();
    if (!mounted) return;
    if (apps.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(ui(context, "未获取到已安装应用列表，可手动输入应用包名"))),
      );
      return;
    }

    var query = '';
    final chosen = await showModalBottomSheet<InstalledAppInfo>(
      context: context,
      isScrollControlled: true,
      showDragHandle: true,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setSheetState) {
          final q = query.trim().toLowerCase();
          final filtered = q.isEmpty
              ? apps
              : apps
                    .where(
                      (a) =>
                          a.label.toLowerCase().contains(q) ||
                          a.packageName.toLowerCase().contains(q),
                    )
                    .toList();
          return DraggableScrollableSheet(
            expand: false,
            initialChildSize: 0.72,
            minChildSize: 0.45,
            maxChildSize: 0.92,
            builder: (_, scrollCtrl) => Column(
              children: [
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
                  child: TextField(
                    autofocus: true,
                    onChanged: (v) => setSheetState(() => query = v),
                    decoration: InputDecoration(
                      prefixIcon: Icon(Icons.search_rounded),
                      hintText: ui(ctx, "搜索手机已安装应用名称或包名..."),
                      border: OutlineInputBorder(),
                      isDense: true,
                    ),
                  ),
                ),
                Expanded(
                  child: ListView.builder(
                    controller: scrollCtrl,
                    itemCount: filtered.length,
                    itemBuilder: (_, i) {
                      final app = filtered[i];
                      return ListTile(
                        leading: _AppIconThumb(
                          iconBytes: app.iconBytes,
                          size: 40,
                        ),
                        title: Text(
                          app.label,
                          style: const TextStyle(fontWeight: FontWeight.w600),
                        ),
                        subtitle: Text(
                          app.packageName,
                          style: const TextStyle(
                            fontFamily: 'monospace',
                            fontSize: 12,
                          ),
                        ),
                        onTap: () => Navigator.of(ctx).pop(app),
                      );
                    },
                  ),
                ),
              ],
            ),
          );
        },
      ),
    );

    if (chosen != null && mounted) {
      setState(() {
        field.controller.text = chosen.displayValue;
        final currentTitle = _titleController.text.trim();
        final defaultTplName = widget.template?.name.trim() ?? '';
        if (currentTitle.isEmpty ||
            currentTitle == _lastAutoAppTitle ||
            (defaultTplName.isNotEmpty && currentTitle == defaultTplName)) {
          _titleController.text = chosen.label;
          _lastAutoAppTitle = chosen.label;
        }
      });
    }
  }

  Future<void> _pickColorDialog() async {
    var tempColor = _colorHex;
    var tempIcon = _iconName;
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlgState) {
          final previewBg =
              VaultCardStyle.parseHex(tempColor) ??
              Theme.of(ctx).colorScheme.primary;
          final previewIcon =
              VaultCardStyle.iconByName(tempIcon) ?? _headerIcon;
          return AlertDialog(
            title: Row(
              children: [
                CircleAvatar(
                  radius: 18,
                  backgroundColor: previewBg,
                  child: Icon(previewIcon, color: Colors.white, size: 20),
                ),
                const SizedBox(width: 12),
                Text(ui(ctx, "选择图标与配色")),
              ],
            ),
            content: SizedBox(
              width: 340,
              child: SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      ui(ctx, "卡片配色"),
                      style: Theme.of(ctx).textTheme.labelMedium,
                    ),
                    const SizedBox(height: 8),
                    Wrap(
                      spacing: 10,
                      runSpacing: 10,
                      children: [
                        for (final c in VaultCardStyle.palette)
                          GestureDetector(
                            onTap: () => setDlgState(() => tempColor = c.hex),
                            child: CircleAvatar(
                              radius: 16,
                              backgroundColor: VaultCardStyle.parseHex(c.hex),
                              child: tempColor == c.hex
                                  ? const Icon(
                                      Icons.check,
                                      color: Colors.white,
                                      size: 16,
                                    )
                                  : null,
                            ),
                          ),
                      ],
                    ),
                    const SizedBox(height: 16),
                    Row(
                      mainAxisAlignment: MainAxisAlignment.spaceBetween,
                      children: [
                        Text(
                          ui(ctx, "常用项目图标"),
                          style: Theme.of(ctx).textTheme.labelMedium,
                        ),
                        if (tempIcon != null)
                          TextButton(
                            style: TextButton.styleFrom(
                              visualDensity: VisualDensity.compact,
                            ),
                            onPressed: () => setDlgState(() => tempIcon = null),
                            child: Text(ui(ctx, "恢复默认")),
                          ),
                      ],
                    ),
                    const SizedBox(height: 6),
                    GridView.builder(
                      shrinkWrap: true,
                      physics: const NeverScrollableScrollPhysics(),
                      gridDelegate:
                          const SliverGridDelegateWithFixedCrossAxisCount(
                            crossAxisCount: 6,
                            mainAxisSpacing: 8,
                            crossAxisSpacing: 8,
                          ),
                      itemCount: VaultCardStyle.icons.length,
                      itemBuilder: (_, idx) {
                        final entry = VaultCardStyle.icons[idx];
                        final selected = tempIcon == entry.id;
                        return Tooltip(
                          message: entry.label,
                          child: InkWell(
                            borderRadius: BorderRadius.circular(10),
                            onTap: () => setDlgState(() => tempIcon = entry.id),
                            child: Container(
                              decoration: BoxDecoration(
                                color: selected
                                    ? previewBg
                                    : Theme.of(ctx)
                                          .colorScheme
                                          .surfaceContainerHighest,
                                borderRadius: BorderRadius.circular(10),
                              ),
                              child: Icon(
                                entry.icon,
                                size: 22,
                                color: selected
                                    ? Colors.white
                                    : Theme.of(ctx)
                                          .colorScheme
                                          .onSurfaceVariant,
                              ),
                            ),
                          ),
                        );
                      },
                    ),
                  ],
                ),
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.of(ctx).pop(false),
                child: Text(ui(ctx, "取消")),
              ),
              FilledButton(
                onPressed: () => Navigator.of(ctx).pop(true),
                child: Text(ui(ctx, "确定")),
              ),
            ],
          );
        },
      ),
    );
    if (ok == true && mounted) {
      setState(() {
        _colorHex = tempColor;
        _iconName = tempIcon;
      });
    }
  }

  Future<void> _pickFolderDialog() async {
    final session = ref.read(vaultSessionProvider);
    final repo = ref.read(vaultRepositoryProvider);
    final folders = session.folders;

    final picked = await showDialog<String?>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: Text(ui(ctx, "选择分类")),
        children: [
          ListTile(
            leading: Icon(
              _folderId == null
                  ? Icons.radio_button_checked_rounded
                  : Icons.radio_button_off_rounded,
            ),
            title: Text(ui(ctx, "未分类")),
            onTap: () => Navigator.of(ctx).pop(''),
          ),
          for (final f in folders)
            ListTile(
              leading: Icon(
                _folderId == f.id
                    ? Icons.radio_button_checked_rounded
                    : Icons.radio_button_off_rounded,
              ),
              title: Text(f.name),
              onTap: () => Navigator.of(ctx).pop(f.id),
            ),
          const Divider(),
          ListTile(
            leading: const Icon(Icons.create_new_folder_outlined),
            title: Text(ui(ctx, "新建分类...")),
            onTap: () async {
              final ctrl = TextEditingController();
              final name = await showDialog<String>(
                context: ctx,
                builder: (c2) => AlertDialog(
                  title: Text(ui(c2, "新建分类")),
                  content: TextField(
                    controller: ctrl,
                    autofocus: true,
                    decoration: InputDecoration(
                      labelText: ui(c2, "分类名称"),
                      border: OutlineInputBorder(),
                    ),
                  ),
                  actions: [
                    TextButton(
                      onPressed: () => Navigator.of(c2).pop(),
                      child: Text(ui(c2, "取消")),
                    ),
                    FilledButton(
                      onPressed: () => Navigator.of(c2).pop(ctrl.text.trim()),
                      child: Text(ui(c2, "创建")),
                    ),
                  ],
                ),
              );
              ctrl.dispose();
              if (name != null &&
                  name.isNotEmpty &&
                  session.vaults.isNotEmpty) {
                final created = await repo.createFolder(
                  vaultId: session.activeVaultId ?? session.vaults.first.id,
                  name: name,
                );
                ref.read(vaultSessionProvider.notifier).refreshAll();
                if (ctx.mounted) Navigator.of(ctx).pop(created.id);
              }
            },
          ),
        ],
      ),
    );

    if (picked != null && mounted) {
      setState(() => _folderId = picked.isEmpty ? null : picked);
    }
  }

  Future<void> _editTagsDialog() async {
    final ctrl = TextEditingController(text: _tags.join(', '));
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(ui(ctx, "管理标签")),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          decoration: InputDecoration(
            labelText: ui(ctx, "标签（多个用逗号分隔）"),
            hintText: ui(ctx, "如 工作, 常用, 金融"),
            border: OutlineInputBorder(),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: Text(ui(ctx, "取消")),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: Text(ui(ctx, "确定")),
          ),
        ],
      ),
    );
    if (ok == true) {
      setState(() {
        _tags
          ..clear()
          ..addAll(
            ctrl.text
                .split(RegExp(r'[,，]'))
                .map((e) => e.trim())
                .where((e) => e.isNotEmpty)
                .toSet(),
          );
      });
    }
    ctrl.dispose();
  }

  Future<void> _attachFile({required bool isImage}) async {
    final existing = widget.existingItem;
    if (existing == null) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(ui(context, "请先点击左上角 ✓ 保存卡片，再添加加密附件"))),
      );
      return;
    }
    final files = await FilePicker.pickFiles(
      type: isImage ? FileType.image : FileType.any,
    );
    if (files.isEmpty) return;
    final file = files.first;
    final bytes = await file.readAsBytes();
    await ref
        .read(vaultRepositoryProvider)
        .addAttachment(
          itemId: existing.id,
          fileName: file.name,
          plaintextBytes: bytes,
          mimeType: isImage ? 'image/png' : 'application/octet-stream',
        );
    ref.read(vaultSessionProvider.notifier).refreshAll();
    if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(ui(context, "已加密添加：{0}", [file.name]))),
      );
    }
  }

  bool _hasUnsavedChanges() {
    final existing = widget.existingItem;
    if (existing == null) {
      if (_titleController.text.trim().isNotEmpty) return true;
      if (_notesController.text.trim().isNotEmpty) return true;
      if (_tags.isNotEmpty) return true;
      return _fields.any((f) => f.controller.text.trim().isNotEmpty);
    }
    if (_titleController.text.trim() != existing.payload.title.trim()) {
      return true;
    }
    if (_notesController.text != existing.payload.notes) return true;
    if (_isFavorite != existing.isFavorite) return true;
    if (_folderId != existing.folderId) return true;
    if (_allowAutofill != existing.payload.allowAutofill) return true;
    if (_tags.length != existing.payload.tags.length ||
        !_tags.every(existing.payload.tags.contains)) {
      return true;
    }
    final oldFields = existing.payload.displayFields;
    if (_fields.length != oldFields.length) return true;
    for (var i = 0; i < _fields.length; i++) {
      if (_fields[i].controller.text != oldFields[i].field.value ||
          _fields[i].label != oldFields[i].field.label ||
          _fields[i].fieldType != oldFields[i].field.fieldType) {
        return true;
      }
    }
    return false;
  }

  Future<void> _handleBackNavigation() async {
    if (_saving) return;
    if (!_hasUnsavedChanges()) {
      if (mounted) Navigator.of(context).pop();
      return;
    }
    final action = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(ui(ctx, "保存更改？")),
        content: Text(ui(ctx, "当前编辑内容尚未保存，离开后将丢失。")),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop('discard'),
            child: Text(ui(ctx, "放弃")),
          ),
          TextButton(
            onPressed: () => Navigator.of(ctx).pop('cancel'),
            child: Text(ui(ctx, "继续编辑")),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop('save'),
            child: Text(ui(ctx, "保存")),
          ),
        ],
      ),
    );
    if (!mounted) return;
    if (action == 'save') {
      await _save();
    } else if (action == 'discard') {
      if (identical(_session.preserveOpenEditor, _preserveDraft)) {
        _session.preserveOpenEditor = null;
      }
      Navigator.of(context).pop();
    }
  }

  Future<void> _save() async {
    var title = _titleController.text.trim();
    if (title.isEmpty &&
        _itemType == VaultItemType.secureNote &&
        _notesController.text.trim().isNotEmpty) {
      final firstLine = _notesController.text
          .trim()
          .split(RegExp(r'\r?\n'))
          .first
          .trim();
      title = firstLine.length > 24 ? firstLine.substring(0, 24) : firstLine;
      _titleController.text = title;
    }
    if (title.isEmpty) {
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text(ui(context, "请填写卡片标题"))));
      return;
    }

    setState(() => _saving = true);

    String username = '';
    String password = '';
    String email = '';
    String phone = '';
    String totpUri = '';
    final urls = <String>[];
    final customFields = <CustomField>[];
    final fieldLayout = <({String key, String label})>[];

    final primaryFields = {
      for (final f in _fields)
        if (f.layoutKey == f.fieldType && f.controller.text.trim().isNotEmpty)
          f.fieldType: f,
    };
    bool isPrimary(_EditableField field, String type, String currentValue) =>
        field.fieldType == type &&
        currentValue.isEmpty &&
        (primaryFields[type] == null || identical(primaryFields[type], field));

    for (final f in _fields) {
      final val = f.controller.text.trim();
      if (val.isEmpty) continue;
      final spec = FieldTypeSpec.byId(f.fieldType);

      final String key;
      if (isPrimary(f, 'login', username)) {
        key = 'login';
        username = val;
      } else if (isPrimary(f, 'password', password)) {
        key = 'password';
        password = f.controller.text;
      } else if (f.fieldType == 'url') {
        key = 'url:${urls.length}';
        urls.add(val);
      } else if (isPrimary(f, 'email', email)) {
        key = 'email';
        email = val;
      } else if (isPrimary(f, 'phone', phone)) {
        key = 'phone';
        phone = val;
      } else if (isPrimary(f, 'totp', totpUri)) {
        key = 'totp';
        totpUri = val;
      } else {
        key = 'custom:${customFields.length}';
        customFields.add(
          CustomField(
            id: f.id,
            label: f.label,
            value: f.fieldType == 'password' ? f.controller.text : val,
            isProtected: spec.isSensitive,
            fieldType: f.fieldType,
          ),
        );
      }
      fieldLayout.add((key: key, label: f.label));
    }

    final payload = VaultItemPayload(
      title: title,
      username: username,
      password: password,
      urls: urls,
      email: email,
      phone: phone,
      totpUri: totpUri,
      tags: List<String>.from(_tags),
      notes: _notesController.text,
      customFields: customFields,
      fieldLayout: fieldLayout,
      passwordHistory: widget.existingItem?.payload.passwordHistory ?? const [],
      attachments: widget.existingItem?.payload.attachments ?? const [],
      passkeys: List<PasskeyCredential>.from(_passkeys),
      colorHex: _colorHex,
      iconName: _iconName,
      importSourceId: widget.existingItem?.payload.importSourceId,
      isArchived: widget.existingItem?.payload.isArchived ?? false,
      allowAutofill: _allowAutofill,
    );

    _session.suspendAutoLock();
    try {
      if (widget.existingItem == null) {
        await _session.createItem(
          type: _itemType,
          payload: payload,
          isFavorite: _isFavorite,
          folderId: _folderId,
          vaultId: _targetVaultId,
        );
      } else {
        await _session.updateItem(
          widget.existingItem!.copyWith(
            type: _itemType,
            payload: payload,
            isFavorite: _isFavorite,
            folderId: _folderId,
            clearFolderId: _folderId == null,
          ),
        );
      }
    } catch (_) {
      if (mounted) {
        setState(() => _saving = false);
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(ui(context, "保存失败，编辑内容仍保留"))));
      }
      return;
    } finally {
      if (_session.mounted) _session.resumeAutoLock();
    }

    if (mounted &&
        _editorRoute?.isCurrent == true &&
        ref.read(vaultSessionProvider).status == VaultAuthStatus.unlocked) {
      if (identical(_session.preserveOpenEditor, _preserveDraft)) {
        _session.preserveOpenEditor = null;
      }
      Navigator.of(context).pop();
    }
  }

  @override
  Widget build(BuildContext context) {
    _editorRoute = ModalRoute.of(context);
    final status = ref.watch(vaultSessionProvider.select((s) => s.status));
    if (status == VaultAuthStatus.locked) return const SizedBox.shrink();
    final generator = ref.watch(passwordGeneratorProvider);
    final theme = Theme.of(context);
    final accent =
        VaultCardStyle.parseHex(_colorHex) ?? theme.colorScheme.primary;
    final history = widget.existingItem?.payload.passwordHistory ?? const [];

    return PopScope(
      // Only intercept the pop while the draft differs from the stored item.
      // With an unchanged draft the route pops normally, so the app bar
      // "discard" button and programmatic pops keep working.
      canPop: !_hasUnsavedChanges(),
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) {
          _handleBackNavigation();
        }
      },
      child: Scaffold(
      appBar: AppBar(
        leading: IconButton(
          tooltip: ui(context, "保存"),
          icon: _saving
              ? const SizedBox(
                  width: 20,
                  height: 20,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Icon(Icons.check_rounded),
          onPressed: _saving ? null : _save,
        ),
        title: Text(
          widget.existingItem != null
              ? ui(context, "编辑卡片")
              : ui(context, widget.template?.name ?? _itemType.labelZh),
          style: const TextStyle(fontSize: 17),
        ),
        actions: [
          IconButton(
            tooltip: ui(context, "分类"),
            icon: Icon(
              _folderId != null ? Icons.folder_rounded : Icons.folder_outlined,
            ),
            onPressed: _pickFolderDialog,
          ),
          IconButton(
            tooltip: ui(context, "标签"),
            icon: const Icon(Icons.label_outline_rounded),
            onPressed: _editTagsDialog,
          ),
          IconButton(
            tooltip: _isFavorite ? ui(context, "取消收藏") : ui(context, "收藏"),
            icon: Icon(
              _isFavorite ? Icons.star_rounded : Icons.star_outline_rounded,
              color: _isFavorite ? Colors.amber.shade700 : null,
            ),
            onPressed: () => setState(() => _isFavorite = !_isFavorite),
          ),
          IconButton(
            tooltip: ui(context, "放弃返回"),
            icon: const Icon(Icons.close_rounded),
            onPressed: () => Navigator.of(context).pop(),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(20, 12, 20, 40),
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: [
              Expanded(
                child: TextField(
                  controller: _titleController,
                  onChanged: (_) => _session.recordUserActivity(),
                  style: theme.textTheme.titleLarge,
                  decoration: InputDecoration(
                    labelText: ui(context, "标题"),
                    hintText: ui(context, "输入卡片名称"),
                    border: UnderlineInputBorder(),
                  ),
                ),
              ),
              const SizedBox(width: 14),
              GestureDetector(
                onTap: _pickColorDialog,
                child: CircleAvatar(
                  radius: 24,
                  backgroundColor: accent,
                  child: Icon(
                    VaultCardStyle.iconByName(_iconName) ?? _headerIcon,
                    color: Colors.white,
                    size: 24,
                  ),
                ),
              ),
            ],
          ),
          if (_tags.isNotEmpty || _folderId != null) ...[
            const SizedBox(height: 10),
            Wrap(
              spacing: 6,
              children: [
                if (_folderId != null)
                  InputChip(
                    avatar: const Icon(Icons.folder_outlined, size: 16),
                    label: Text(
                      ref
                              .watch(vaultSessionProvider)
                              .folders
                              .where((f) => f.id == _folderId)
                              .firstOrNull
                              ?.name ??
                          ui(context, "已分类"),
                      style: const TextStyle(fontSize: 12),
                    ),
                    visualDensity: VisualDensity.compact,
                    onPressed: _pickFolderDialog,
                    onDeleted: () => setState(() => _folderId = null),
                  ),
                ..._tags.map(
                  (t) => Chip(
                    label: Text(t, style: const TextStyle(fontSize: 12)),
                    visualDensity: VisualDensity.compact,
                    onDeleted: () => setState(() => _tags.remove(t)),
                  ),
                ),
              ],
            ),
          ],
          const SizedBox(height: 16),

          if (_fields.length > 1)
            Align(
              alignment: Alignment.centerRight,
              child: TextButton.icon(
                onPressed: _reorderFields,
                icon: const Icon(Icons.sort_rounded),
                label: Text(ui(context, "排序项目")),
              ),
            ),
          // 动态下划线字段列表
          for (var i = 0; i < _fields.length; i++) ...[
            KeyedSubtree(
              key: ObjectKey(_fields[i]),
              child: _buildDynamicFieldRow(_fields[i], i, generator, theme),
            ),
            const SizedBox(height: 14),
          ],

          // 居中按钮：添加其它条目
          Center(
            child: PopupMenuButton<FieldTypeSpec>(
              onSelected: _appendFieldOfType,
              itemBuilder: (ctx) => [...FieldTypeSpec.all, _customField]
                  .map(
                    (spec) => PopupMenuItem<FieldTypeSpec>(
                      value: spec,
                      child: Row(
                        children: [
                          Icon(spec.icon, size: 18),
                          const SizedBox(width: 10),
                          Text(ui(ctx, spec.labelZh)),
                        ],
                      ),
                    ),
                  )
                  .toList(),
              child: Container(
                padding: const EdgeInsets.symmetric(
                  horizontal: 20,
                  vertical: 10,
                ),
                decoration: BoxDecoration(
                  color: theme.colorScheme.surfaceContainerHighest,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Icon(
                      Icons.add_rounded,
                      size: 18,
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                    const SizedBox(width: 6),
                    Text(
                      ui(context, "添加其它条目"),
                      style: TextStyle(
                        color: theme.colorScheme.onSurfaceVariant,
                        fontWeight: FontWeight.w500,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),

          // 历史密码直接展示在编辑页（支持查看、复制、一键恢复）
          if (history.isNotEmpty) ...[
            const SizedBox(height: 18),
            Card(
              elevation: 0,
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(12),
                side: BorderSide(color: theme.colorScheme.outlineVariant),
              ),
              child: ExpansionTile(
                leading: const Icon(Icons.history_rounded, size: 20),
                title: Text(ui(context, "历史密码 ({0})", [history.length])),
                trailing: IconButton(
                  tooltip: _showHistoryPasswords
                      ? ui(context, "隐藏")
                      : ui(context, "显示"),
                  icon: Icon(
                    _showHistoryPasswords
                        ? Icons.visibility_off_rounded
                        : Icons.visibility_rounded,
                    size: 18,
                  ),
                  onPressed: () => setState(
                    () => _showHistoryPasswords = !_showHistoryPasswords,
                  ),
                ),
                children: [
                  for (final h in history)
                    ListTile(
                      dense: true,
                      title: Text(
                        _showHistoryPasswords ? h.password : '••••••••••••',
                        style: const TextStyle(fontFamily: 'monospace'),
                      ),
                      subtitle: Text(
                        h.changedAt.toLocal().toString().substring(0, 19),
                        style: theme.textTheme.bodySmall,
                      ),
                      trailing: TextButton(
                        onPressed: () {
                          final pwdField = _fields
                              .where((f) => f.fieldType == 'password')
                              .firstOrNull;
                          if (pwdField != null) {
                            setState(
                              () => pwdField.controller.text = h.password,
                            );
                          }
                        },
                        child: Text(ui(context, "填入")),
                      ),
                    ),
                ],
              ),
            ),
          ],

          const SizedBox(height: 20),

          TextField(
            controller: _notesController,
            onChanged: (_) => _session.recordUserActivity(),
            keyboardType: TextInputType.multiline,
            maxLines: null,
            minLines: 3,
            decoration: InputDecoration(
              labelText: ui(context, "笔记"),
              hintText: ui(context, "输入备注或安全笔记..."),
              border: UnderlineInputBorder(),
            ),
          ),

          const SizedBox(height: 16),

          Card(
            elevation: 0,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(12),
              side: BorderSide(color: theme.colorScheme.outlineVariant),
            ),
            child: SwitchListTile(
              secondary: Icon(
                _allowAutofill ? Icons.bolt_rounded : Icons.block_rounded,
              ),
              title: Text(ui(context, "允许自动填充")),
              subtitle: Text(ui(context, "关闭后，此密码不会出现在 Android 自动填充候选列表中")),
              value: _allowAutofill,
              onChanged: (v) => setState(() => _allowAutofill = v),
            ),
          ),

          const SizedBox(height: 20),

          _buildPasskeySection(theme),

          const SizedBox(height: 20),

          Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              FilledButton.tonalIcon(
                onPressed: () => _attachFile(isImage: true),
                icon: const Icon(Icons.image_outlined, size: 18),
                label: Text(ui(context, "附加图片")),
              ),
              const SizedBox(width: 12),
              FilledButton.tonalIcon(
                onPressed: () => _attachFile(isImage: false),
                icon: const Icon(Icons.attach_file_rounded, size: 18),
                label: Text(ui(context, "附件")),
              ),
            ],
          ),
        ],
      ),
    ),
    );
  }

  /// 站点通行密钥（WebAuthn / FIDO2）区块：为本条目生成新密钥或删除已有密钥。
  Widget _buildPasskeySection(ThemeData theme) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Icon(Icons.key_rounded, size: 18, color: theme.colorScheme.primary),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                _passkeys.isEmpty
                    ? ui(context, "通行密钥")
                    : ui(context, "通行密钥 ({0})", [_passkeys.length]),
                style: theme.textTheme.titleSmall,
              ),
            ),
            TextButton.icon(
              onPressed: _saving ? null : _addPasskey,
              icon: const Icon(Icons.add_circle_outline_rounded, size: 18),
              label: Text(ui(context, "添加")),
            ),
            const SizedBox(width: 4),
            TextButton.icon(
              onPressed: _saving ? null : _importPasskeyFromQr,
              icon: const Icon(Icons.qr_code_scanner_rounded, size: 18),
              label: Text(ui(context, "扫码导入")),
            ),
          ],
        ),
        if (_passkeys.isEmpty)
          Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Text(
              ui(context, "为本条目创建一个站点通行密钥，可在浏览器扩展中免密登录"),
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ),
        for (final (index, pk) in _passkeys.indexed)
          ListTile(
            contentPadding: EdgeInsets.zero,
            dense: true,
            leading: const Icon(Icons.key_rounded),
            title: Text(pk.username, overflow: TextOverflow.ellipsis),
            subtitle: Text(pk.rpId, overflow: TextOverflow.ellipsis),
            trailing: IconButton(
              tooltip: ui(context, "删除"),
              icon: const Icon(Icons.delete_outline_rounded),
              onPressed: _saving
                  ? null
                  : () => setState(() => _passkeys.removeAt(index)),
            ),
          ),
      ],
    );
  }

  Future<void> _addPasskey() async {
    final username = _firstLoginValue();
    final rpId = _deriveRpId();
    if (rpId == null) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            ui(context, "请先填写 https:// 开头的网址，再添加通行密钥"),
          ),
        ),
      );
      return;
    }
    if (username.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(ui(context, "请先填写账号，再添加通行密钥"))),
      );
      return;
    }
    if (_passkeys.any(
      (k) => k.rpId == rpId && k.username.toLowerCase() == username.toLowerCase(),
    )) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(ui(context, "该账号在此站点已有通行密钥"))),
      );
      return;
    }
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(ui(ctx, "添加通行密钥")),
        content: Text(ui(ctx, "将为 {0} 在 {1} 创建一个新的站点通行密钥", [username, rpId])),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: Text(ui(ctx, "取消")),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: Text(ui(ctx, "创建")),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    setState(() => _saving = true);
    try {
      final crypto = ref.read(cryptoEngineProvider);
      final rust = crypto is DartCryptoEngine ? crypto.nativeCore : null;
      final created = DesktopPasskey.create(
        rpId: rpId,
        origin: 'https://$rpId',
        challenge: DesktopPasskey.encode(_randomChallenge(rust)),
        userHandle: DesktopPasskey.encode(_randomUserHandle(rust)),
        username: username,
        rust: rust,
      );
      if (!mounted) return;
      setState(() {
        _passkeys.add(created.passkey);
        _saving = false;
      });
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(ui(context, "通行密钥已添加，保存条目后生效"))),
      );
    } catch (e) {
      if (mounted) {
        setState(() => _saving = false);
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(ui(context, "生成通行密钥失败，请重试"))),
        );
      }
    }
  }

  String _firstLoginValue() {
    for (final f in _fields) {
      if (f.fieldType != 'login' && f.fieldType != 'email') continue;
      final v = f.controller.text.trim();
      if (v.isNotEmpty) return v;
    }
    return '';
  }

  /// 从条目的第一个 https 网址推导 WebAuthn RP ID（仅保留主机名）。
  String? _deriveRpId() {
    for (final f in _fields) {
      if (f.fieldType != 'url') continue;
      final raw = f.controller.text.trim();
      if (raw.isEmpty) continue;
      final uri = Uri.tryParse(
        raw.contains('://') ? raw : 'https://$raw',
      );
      final host = uri?.host.toLowerCase();
      if (host != null && host.isNotEmpty && host.contains('.')) {
        return host;
      }
    }
    return null;
  }

  static Uint8List _randomUserHandle(RustVaultCrypto? rust) {
    return rust?.randomBytes(16) ?? _fallbackRandom(16);
  }

  /// Rust 与 Dart 路径都要求 challenge 为 16-1024 字节的 base64url 值。
  static Uint8List _randomChallenge(RustVaultCrypto? rust) {
    return rust?.randomBytes(32) ?? _fallbackRandom(32);
  }

  static Uint8List _fallbackRandom(int length) {
    final random = Random.secure();
    return Uint8List.fromList(
      List.generate(length, (_) => random.nextInt(256)),
    );
  }

  /// 从二维码导入通行密钥：支持 otpauth-migration 迁移二维码与手动粘贴。
  Future<void> _importPasskeyFromQr() async {
    final raw = await Navigator.of(context).push<String>(
      MaterialPageRoute(builder: (_) => const PasskeyQrScannerScreen()),
    );
    if (raw == null || raw.isEmpty || !mounted) return;

    final draft = parseOtpauthMigration(raw);
    if (draft != null) {
      await _applyImportedPasskey(
        username: draft.username,
        rpId: draft.rpId,
        privateKeyPkcs8: draft.privateKeyPkcs8,
        userHandle: draft.userHandle,
        credentialId: draft.credentialId,
      );
      return;
    }

    // 非 otpauth-migration 格式：提示并让用户确认是否按 FIDO 密钥句柄导入。
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(ui(ctx, "导入二维码内容")),
        content: Text(ui(ctx, "未识别为 otpauth-migration 迁移二维码。\n\n内容：\n{0}", [raw])),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: Text(ui(ctx, "取消")),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: Text(ui(ctx, "仍然导入")),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    await _applyImportedPasskey(
      username: _firstLoginValue(),
      rpId: _deriveRpId() ?? '',
      privateKeyPkcs8: base64UrlNoPad(utf8.encode(raw)),
      userHandle: '',
      credentialId: '',
    );
  }

  Future<void> _applyImportedPasskey({
    required String username,
    required String rpId,
    required String privateKeyPkcs8,
    required String userHandle,
    required String credentialId,
  }) async {
    if (username.isEmpty || rpId.isEmpty || privateKeyPkcs8.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            ui(context, "导入失败：请先填写账号与 https 网址，再扫码导入"),
          ),
        ),
      );
      return;
    }
    if (_passkeys.any(
      (k) => k.rpId == rpId && k.username.toLowerCase() == username.toLowerCase(),
    )) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(ui(context, "该账号在此站点已有通行密钥"))),
      );
      return;
    }
    final passkey = PasskeyCredential(
      credentialId: credentialId.isEmpty
          ? base64UrlNoPad(utf8.encode('$rpId|$username|$userHandle'))
          : credentialId,
      rpId: rpId,
      userHandle: userHandle,
      username: username,
      privateKeyPkcs8: privateKeyPkcs8,
      createdAt: DateTime.now().toUtc(),
    );
    if (!mounted) return;
    setState(() => _passkeys.add(passkey));
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(ui(context, "已扫码导入通行密钥，保存条目后生效"))),
    );
  }

  Widget _buildDynamicFieldRow(
    _EditableField field,
    int index,
    PasswordGenerator generator,
    ThemeData theme,
  ) {
    final isPassword = field.fieldType == 'password';
    final isLoginOrEmail =
        field.fieldType == 'login' || field.fieldType == 'email';
    final isApp = field.fieldType == 'app';
    final isTotp = field.fieldType == 'totp';
    final strength = isPassword
        ? generator.evaluateStrength(field.controller.text)
        : null;
    final totpParsed = isTotp && field.controller.text.trim().isNotEmpty
        ? TotpConfig.tryParse(field.controller.text)
        : null;

    if (isApp && field.controller.text.trim().isNotEmpty) {
      final raw = field.controller.text.trim();
      final matched = ref.read(androidSecurityProvider).findCachedApp(raw);
      final appName = matched?.label ?? InstalledAppInfo.extractLabel(raw);
      final pkgName =
          matched?.packageName ?? InstalledAppInfo.extractPackageName(raw);
      return InkWell(
        onTap: () => _openInstalledAppPicker(field),
        borderRadius: BorderRadius.circular(8),
        child: Container(
          padding: const EdgeInsets.symmetric(vertical: 8),
          decoration: BoxDecoration(
            border: Border(
              bottom: BorderSide(color: theme.colorScheme.outlineVariant),
            ),
          ),
          child: Row(
            children: [
              _AppIconThumb(iconBytes: matched?.iconBytes, size: 38),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      ui(context, field.label),
                      style: theme.textTheme.labelSmall?.copyWith(
                        color: theme.colorScheme.onSurfaceVariant,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      appName.isNotEmpty ? appName : raw,
                      style: theme.textTheme.bodyLarge?.copyWith(
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    if (pkgName.isNotEmpty)
                      Text(
                        pkgName,
                        style: theme.textTheme.bodySmall?.copyWith(
                          fontFamily: 'monospace',
                          color: theme.colorScheme.onSurfaceVariant,
                        ),
                      ),
                  ],
                ),
              ),
              IconButton(
                tooltip: ui(context, "更换应用"),
                icon: Icon(
                  Icons.apps_rounded,
                  size: 20,
                  color: theme.colorScheme.primary,
                ),
                onPressed: () => _openInstalledAppPicker(field),
              ),
              IconButton(
                tooltip: ui(context, "删除此字段"),
                icon: Icon(
                  Icons.close_rounded,
                  size: 18,
                  color: theme.colorScheme.outline,
                ),
                onPressed: () {
                  setState(() {
                    final removed = _fields.removeAt(index);
                    removed.dispose();
                  });
                },
              ),
            ],
          ),
        ),
      );
    }

    final isMultilineText = field.fieldType == 'text' && !field.obscure;
    final keyboardType = switch (field.fieldType) {
      'number' || 'pin' => TextInputType.number,
      'phone' => TextInputType.phone,
      'email' => TextInputType.emailAddress,
      'url' => TextInputType.url,
      'text' => isMultilineText ? TextInputType.multiline : TextInputType.text,
      _ => TextInputType.text,
    };

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        TextField(
          controller: field.controller,
          keyboardType: keyboardType,
          obscureText: field.obscure,
          minLines: 1,
          maxLines: isMultilineText ? null : 1,
          readOnly: isApp,
          onTap: isApp ? () => _openInstalledAppPicker(field) : null,
          onChanged: (_) {
            _session.recordUserActivity();
            if (isPassword || isTotp) setState(() {});
          },
          decoration: InputDecoration(
            labelText: field.fieldType == 'text'
                ? field.label
                : ui(context, field.label),
            hintText: isTotp
                ? ui(context, "扫描二维码或输入 Base32 / otpauth://")
                : (isApp ? ui(context, "点击选择手机已安装应用（自动填充标题）") : null),
            border: const UnderlineInputBorder(),
            isDense: true,
            suffixIcon: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                if (isLoginOrEmail)
                  IconButton(
                    tooltip: ui(context, "选择最近使用的账号"),
                    icon: Icon(
                      Icons.person_outline_rounded,
                      size: 20,
                      color: theme.colorScheme.primary,
                    ),
                    onPressed: () => _openRecentAccountsPicker(field),
                  ),
                if (isPassword)
                  IconButton(
                    tooltip: ui(context, "自定义生成密码"),
                    icon: Icon(
                      Icons.key_rounded,
                      size: 20,
                      color: theme.colorScheme.primary,
                    ),
                    onPressed: () => _openInlinePasswordGenerator(field),
                  ),
                if (isTotp)
                  IconButton(
                    tooltip: ui(context, "扫描 2FA 二维码"),
                    icon: Icon(
                      Icons.qr_code_scanner_rounded,
                      size: 20,
                      color: theme.colorScheme.primary,
                    ),
                    onPressed: () => _scanTotpQr(field),
                  ),
                if (isApp)
                  IconButton(
                    tooltip: ui(context, "选择手机已安装应用"),
                    icon: Icon(
                      Icons.apps_rounded,
                      size: 20,
                      color: theme.colorScheme.primary,
                    ),
                    onPressed: () => _openInstalledAppPicker(field),
                  ),
                IconButton(
                  tooltip: ui(context, "删除此字段"),
                  icon: Icon(
                    Icons.close_rounded,
                    size: 18,
                    color: theme.colorScheme.outline,
                  ),
                  onPressed: () {
                    setState(() {
                      final removed = _fields.removeAt(index);
                      removed.dispose();
                    });
                  },
                ),
              ],
            ),
          ),
        ),
        if (isPassword &&
            strength != null &&
            field.controller.text.isNotEmpty) ...[
          const SizedBox(height: 6),
          _FiveSegmentStrengthBar(score: strength.score),
        ],
        if (isTotp && field.controller.text.trim().isNotEmpty) ...[
          const SizedBox(height: 4),
          Row(
            children: [
              Icon(
                totpParsed != null
                    ? Icons.verified_rounded
                    : Icons.error_outline_rounded,
                size: 14,
                color: totpParsed != null ? Colors.green : Colors.orange,
              ),
              const SizedBox(width: 4),
              Expanded(
                child: Text(
                  totpParsed != null
                      ? ui(context, "已识别 2FA 密钥（{0} 位 / {1} 秒）", [
                          totpParsed.digits,
                          totpParsed.period,
                        ])
                      : ui(context, "密钥格式无效，请点击右侧扫码或输入 Base32 / otpauth://"),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: totpParsed != null ? Colors.green : Colors.orange,
                  ),
                ),
              ),
            ],
          ),
        ],
      ],
    );
  }
}

class _AppIconThumb extends StatelessWidget {
  const _AppIconThumb({required this.iconBytes, this.size = 38});

  final Uint8List? iconBytes;
  final double size;

  @override
  Widget build(BuildContext context) {
    final bytes = iconBytes;
    if (bytes != null && bytes.isNotEmpty) {
      return ClipRRect(
        borderRadius: BorderRadius.circular(8),
        child: Image.memory(
          bytes,
          width: size,
          height: size,
          fit: BoxFit.cover,
          gaplessPlayback: true,
        ),
      );
    }
    return CircleAvatar(
      radius: size / 2,
      child: Icon(Icons.android_rounded, size: size * 0.55),
    );
  }
}

class _FiveSegmentStrengthBar extends StatelessWidget {
  const _FiveSegmentStrengthBar({required this.score});

  final int score;

  @override
  Widget build(BuildContext context) {
    final activeSegments = (score / 20).ceil().clamp(1, 5);
    final activeColor = switch (activeSegments) {
      1 => Colors.red,
      2 => Colors.deepOrange,
      3 => Colors.amber.shade700,
      4 => Colors.lightGreen.shade700,
      _ => Colors.green,
    };

    return Row(
      children: [
        for (var i = 0; i < 5; i++) ...[
          Expanded(
            child: Container(
              height: 4,
              decoration: BoxDecoration(
                color: i < activeSegments
                    ? activeColor
                    : Theme.of(context).colorScheme.surfaceContainerHighest,
                borderRadius: BorderRadius.circular(2),
              ),
            ),
          ),
          if (i < 4) const SizedBox(width: 4),
        ],
      ],
    );
  }
}
