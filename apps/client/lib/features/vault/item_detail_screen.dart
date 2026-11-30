import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/crypto/totp_engine.dart';
import '../../core/security/android_security_service.dart';
import '../../core/state/vault_providers.dart';
import '../../core/vault/vault_models.dart';
import '../browser/in_app_browser_screen.dart';
import 'item_editor_screen.dart';

class ItemDetailScreen extends ConsumerStatefulWidget {
  const ItemDetailScreen({super.key, required this.itemId});

  final String itemId;

  @override
  ConsumerState<ItemDetailScreen> createState() => _ItemDetailScreenState();
}

class _ItemDetailScreenState extends ConsumerState<ItemDetailScreen> {
  bool _showPassword = false;
  Timer? _totpTimer;
  String? _totpCode;
  int _totpRemaining = 30;

  @override
  void initState() {
    super.initState();
    _refreshTotp();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) {
        ref.read(vaultSessionProvider.notifier).recordItemViewed(widget.itemId);
      }
    });
    final initialItem = ref.read(vaultRepositoryProvider).getItemById(widget.itemId);
    final appValues = [
      if (initialItem != null)
        for (final cf in initialItem.payload.customFields)
          if (cf.fieldType == 'app' && cf.value.trim().isNotEmpty) cf.value,
    ];
    if (appValues.isNotEmpty) {
      ref
          .read(androidSecurityProvider)
          .prefetchIconsForPackages(appValues)
          .then((ok) {
        if (ok && mounted) setState(() {});
      });
    }
    _totpTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      _refreshTotp();
    });
  }

  @override
  void dispose() {
    _totpTimer?.cancel();
    super.dispose();
  }

  Future<void> _refreshTotp() async {
    final item = ref.read(vaultRepositoryProvider).getItemById(widget.itemId);
    final raw = item?.payload.totpUri ?? '';
    final config = TotpConfig.tryParse(raw);
    if (config == null) {
      if (_totpCode != null && mounted) {
        setState(() => _totpCode = null);
      }
      return;
    }
    final code = await TotpEngine.generateCode(config);
    final remaining = TotpEngine.remainingSeconds(config);
    if (mounted) {
      setState(() {
        _totpCode = code;
        _totpRemaining = remaining;
      });
    }
  }

  Future<void> _copySensitive(String label, String value) async {
    final sec = ref.read(androidSecurityProvider);
    await sec.copySensitive(value);
    if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('$label ${sec.copyFeedbackText}')),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    ref.watch(vaultSessionProvider);
    final item = ref.watch(vaultRepositoryProvider).getItemById(widget.itemId);
    if (item == null) {
      return Scaffold(
        appBar: AppBar(title: const Text('条目详情')),
        body: const Center(child: Text('条目不存在或已删除')),
      );
    }

    final payload = item.payload;
    final theme = Theme.of(context);

    return Scaffold(
      appBar: AppBar(
        title: Text(payload.title.isEmpty ? '未命名条目' : payload.title),
        actions: [
          IconButton(
            tooltip: item.isFavorite ? '取消收藏' : '收藏',
            icon: Icon(
              item.isFavorite ? Icons.star_rounded : Icons.star_outline_rounded,
            ),
            onPressed: () =>
                ref.read(vaultSessionProvider.notifier).toggleFavorite(item.id),
          ),
          if (!item.isDeleted)
            IconButton(
              tooltip: payload.isArchived ? '取消归档' : '归档',
              icon: Icon(
                payload.isArchived
                    ? Icons.unarchive_outlined
                    : Icons.archive_outlined,
              ),
              onPressed: () async {
                await ref
                    .read(vaultSessionProvider.notifier)
                    .toggleArchive(item.id);
                if (context.mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(
                      content: Text(payload.isArchived ? '已取消归档' : '已归档'),
                    ),
                  );
                }
              },
            ),
          if (!item.isDeleted)
            IconButton(
              tooltip: '编辑',
              icon: const Icon(Icons.edit_rounded),
              onPressed: () {
                Navigator.of(context).push(
                  MaterialPageRoute<void>(
                    builder: (_) => ItemEditorScreen(existingItem: item),
                  ),
                );
              },
            ),
          IconButton(
            tooltip: item.isDeleted ? '永久删除' : '移入回收站',
            icon: const Icon(Icons.delete_outline_rounded),
            onPressed: () async {
              final notifier = ref.read(vaultSessionProvider.notifier);
              if (item.isDeleted) {
                await notifier.permanentlyDelete(item.id);
              } else {
                await notifier.softDelete(item.id);
              }
              if (context.mounted) Navigator.of(context).pop();
            },
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 40),
        children: [
          // 统一卡片头部（显示真实应用图标或自定义图标 + 配色）
          Card(
            child: ListTile(
              contentPadding:
                  const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
              leading: CircleAvatar(
                radius: 24,
                backgroundColor: VaultCardStyle.parseHex(payload.colorHex) ??
                    theme.colorScheme.primaryContainer,
                child: Icon(
                  VaultCardStyle.iconByName(payload.iconName) ?? item.type.icon,
                  color: payload.colorHex != null
                      ? Colors.white
                      : theme.colorScheme.onPrimaryContainer,
                ),
              ),
              title: Text(
                payload.title.isEmpty ? '未命名条目' : payload.title,
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.bold,
                ),
              ),
              subtitle: Text(
                item.type.labelZh,
                style: theme.textTheme.bodySmall,
              ),
            ),
          ),
          const SizedBox(height: 10),
          if (item.isDeleted)
            Card(
              color: theme.colorScheme.errorContainer,
              child: ListTile(
                leading: const Icon(Icons.restore_from_trash_rounded),
                title: const Text('此条目位于回收站'),
                trailing: FilledButton(
                  onPressed: () async {
                    await ref
                        .read(vaultSessionProvider.notifier)
                        .restore(item.id);
                  },
                  child: const Text('恢复'),
                ),
              ),
            ),
          if (payload.username.isNotEmpty) ...[
            const SizedBox(height: 8),
            _FieldCard(
              label: '用户名',
              value: payload.username,
              onCopy: () => _copySensitive('用户名', payload.username),
            ),
          ],
          if (payload.password.isNotEmpty) ...[
            const SizedBox(height: 8),
            Card(
              clipBehavior: Clip.antiAlias,
              child: ListTile(
                onTap: () => _copySensitive('密码', payload.password),
                title: const Text('密码', style: TextStyle(fontSize: 12)),
                subtitle: Padding(
                  padding: const EdgeInsets.only(top: 4),
                  child: _showPassword
                      ? _ColoredPasswordText(password: payload.password)
                      : const Text(
                          '••••••••••••••••',
                          style: TextStyle(
                            fontFamily: 'monospace',
                            fontSize: 16,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                ),
                trailing: IconButton(
                  tooltip: _showPassword ? '隐藏密码' : '显示密码',
                  icon: Icon(
                    _showPassword
                        ? Icons.visibility_off_rounded
                        : Icons.visibility_rounded,
                  ),
                  onPressed: () =>
                      setState(() => _showPassword = !_showPassword),
                ),
              ),
            ),
          ],
          if (_totpCode != null) ...[
            const SizedBox(height: 8),
            Card(
              clipBehavior: Clip.antiAlias,
              elevation: 0,
              color: theme.colorScheme.secondaryContainer.withValues(alpha: 0.4),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(14),
                side: BorderSide(color: theme.colorScheme.outlineVariant),
              ),
              child: ListTile(
                onTap: () => _copySensitive('验证码', _totpCode!),
                leading: SizedBox(
                  width: 32,
                  height: 32,
                  child: Stack(
                    alignment: Alignment.center,
                    children: [
                      CircularProgressIndicator(
                        value: _totpRemaining / 30.0,
                        strokeWidth: 3,
                      ),
                      Text(
                        '$_totpRemaining',
                        style: const TextStyle(fontSize: 11),
                      ),
                    ],
                  ),
                ),
                title: const Text('两步验证 (2FA / TOTP)', style: TextStyle(fontSize: 12)),
                subtitle: Text(
                  _totpCode!,
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 22,
                    letterSpacing: 3,
                    fontWeight: FontWeight.bold,
                  ),
                ),
              ),
            ),
          ],
          if (payload.urls.isNotEmpty) ...[
            const SizedBox(height: 8),
            Card(
              clipBehavior: Clip.antiAlias,
              child: ListTile(
                onTap: () => _copySensitive('网址', payload.urls.first),
                title: const Text('网站网址', style: TextStyle(fontSize: 12)),
                subtitle: Text(
                  payload.urls.join('\n'),
                  style: const TextStyle(fontSize: 15),
                ),
                trailing: IconButton(
                  tooltip: '打开网页',
                  icon: const Icon(Icons.open_in_browser_rounded),
                  onPressed: () {
                    final targetUrl = payload.urls.first;
                    if (ref.read(appThemeProvider).useBuiltInBrowser) {
                      Navigator.of(context).push(
                        MaterialPageRoute<void>(
                          builder: (_) => InAppBrowserScreen(
                            initialUrl: targetUrl,
                            linkedItem: item,
                          ),
                        ),
                      );
                    } else {
                      ref
                          .read(androidSecurityProvider)
                          .openExternalUrl(targetUrl);
                    }
                  },
                ),
              ),
            ),
          ],
          if (payload.email.isNotEmpty) ...[
            const SizedBox(height: 8),
            _FieldCard(
              label: '邮箱',
              value: payload.email,
              onCopy: () => _copySensitive('邮箱', payload.email),
            ),
          ],
          if (payload.phone.isNotEmpty) ...[
            const SizedBox(height: 8),
            _FieldCard(
              label: '手机号码',
              value: payload.phone,
              onCopy: () => _copySensitive('手机号', payload.phone),
            ),
          ],
          for (final entry in payload.extraFields.entries) ...[
            const SizedBox(height: 8),
            _FieldCard(
              label: entry.key,
              value: entry.value,
              onCopy: () => _copySensitive(entry.key, entry.value),
            ),
          ],
          for (final cf in payload.customFields) ...[
            const SizedBox(height: 8),
            if (cf.fieldType == 'app')
              _AppFieldCard(
                label: cf.label,
                rawValue: cf.value,
                appInfo: ref.read(androidSecurityProvider).findCachedApp(cf.value),
                onCopy: () => _copySensitive(
                  cf.label,
                  InstalledAppInfo.extractPackageName(cf.value).isNotEmpty
                      ? InstalledAppInfo.extractPackageName(cf.value)
                      : cf.value,
                ),
              )
            else
              _FieldCard(
                label: cf.label,
                value: cf.isProtected && !_showPassword ? '••••••••' : cf.value,
                onCopy: () => _copySensitive(cf.label, cf.value),
              ),
          ],
          if (payload.passkeys.isNotEmpty) ...[
            const SizedBox(height: 16),
            Text('通行密钥 (${payload.passkeys.length})',
                style: theme.textTheme.titleSmall),
            for (final pk in payload.passkeys)
              ListTile(
                dense: true,
                leading: const Icon(Icons.key_rounded),
                title: Text(pk.rpId),
                subtitle: Text('${pk.username} · 已随保险库端到端同步（换机可用）'),
                trailing: item.isDeleted
                    ? null
                    : IconButton(
                        tooltip: '删除通行密钥',
                        icon: const Icon(Icons.delete_outline_rounded),
                        onPressed: () async {
                          await ref
                              .read(vaultSessionProvider.notifier)
                              .deletePasskey(pk.credentialId);
                        },
                      ),
              ),
          ],
          if (payload.attachments.isNotEmpty) ...[
            const SizedBox(height: 16),
            Text('加密附件 (${payload.attachments.length})',
                style: theme.textTheme.titleSmall),
            for (final att in payload.attachments)
              ListTile(
                dense: true,
                leading: const Icon(Icons.attach_file_rounded),
                title: Text(att.fileName),
                subtitle: Text('${(att.byteSize / 1024).toStringAsFixed(1)} KB · 本地加密存储'),
                trailing: IconButton(
                  icon: const Icon(Icons.delete_outline_rounded),
                  onPressed: () async {
                    await ref
                        .read(vaultRepositoryProvider)
                        .deleteAttachment(item.id, att.id);
                    ref.read(vaultSessionProvider.notifier).refreshAll();
                  },
                ),
              ),
          ],
          if (payload.notes.isNotEmpty) ...[
            const SizedBox(height: 8),
            _FieldCard(
              label: '安全笔记',
              value: payload.notes,
              onCopy: () => _copySensitive('笔记', payload.notes),
            ),
          ],
          if (payload.tags.isNotEmpty) ...[
            const SizedBox(height: 12),
            Wrap(
              spacing: 8,
              children: payload.tags.map((t) => Chip(label: Text(t))).toList(),
            ),
          ],
          const SizedBox(height: 12),
          Card(
            elevation: 0,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(14),
              side: BorderSide(color: theme.colorScheme.outlineVariant),
            ),
            child: SwitchListTile(
              secondary: Icon(
                payload.allowAutofill
                    ? Icons.bolt_rounded
                    : Icons.block_rounded,
              ),
              title: const Text('允许自动填充'),
              subtitle: Text(
                payload.allowAutofill
                    ? '已启用，Android 自动填充与内置浏览器填表将显示此条目'
                    : '已关闭，此条目不会出现在 Android 自动填充候选列表中',
              ),
              value: payload.allowAutofill,
              onChanged: item.isDeleted
                  ? null
                  : (_) => ref
                      .read(vaultSessionProvider.notifier)
                      .toggleAutofill(item.id),
            ),
          ),
          if (payload.password.isNotEmpty || payload.passwordHistory.isNotEmpty) ...[
            const SizedBox(height: 16),
            Card(
              elevation: 0,
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(14),
                side: BorderSide(color: theme.colorScheme.outlineVariant),
              ),
              child: ExpansionTile(
                leading: const Icon(Icons.history_rounded),
                title: Text('密码历史记录 (${payload.passwordHistory.length})'),
                subtitle: const Text('每次新建或修改密码均自动记录时间与版本'),
                children: payload.passwordHistory.isEmpty
                    ? const [
                        ListTile(
                          dense: true,
                          title: Text('暂无历史变更记录'),
                        ),
                      ]
                    : [
                        for (final h in payload.passwordHistory)
                          ListTile(
                            dense: true,
                            onTap: () => _copySensitive('历史密码', h.password),
                            title: Text(
                              _showPassword ? h.password : '••••••••••••',
                              style: const TextStyle(fontFamily: 'monospace'),
                            ),
                            subtitle: Text(
                              h.changedAt.toLocal().toString().substring(0, 19),
                              style: theme.textTheme.bodySmall,
                            ),
                          ),
                      ],
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _ColoredPasswordText extends StatelessWidget {
  const _ColoredPasswordText({required this.password});

  final String password;

  @override
  Widget build(BuildContext context) {
    final defaultColor = Theme.of(context).colorScheme.onSurface;
    final spans = <TextSpan>[];
    for (final rune in password.runes) {
      final ch = String.fromCharCode(rune);
      Color color = defaultColor;
      if (RegExp(r'[0-9]').hasMatch(ch)) {
        color = Colors.blue;
      } else if (RegExp(r'[^a-zA-Z0-9]').hasMatch(ch)) {
        color = Colors.deepOrange;
      }
      spans.add(TextSpan(text: ch, style: TextStyle(color: color)));
    }
    return Text.rich(
      TextSpan(
        style: const TextStyle(
          fontFamily: 'monospace',
          fontSize: 16,
          fontWeight: FontWeight.w600,
        ),
        children: spans,
      ),
    );
  }
}

class _AppFieldCard extends StatelessWidget {
  const _AppFieldCard({
    required this.label,
    required this.rawValue,
    required this.appInfo,
    required this.onCopy,
  });

  final String label;
  final String rawValue;
  final InstalledAppInfo? appInfo;
  final VoidCallback onCopy;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final appName = appInfo?.label ?? InstalledAppInfo.extractLabel(rawValue);
    final pkgName =
        appInfo?.packageName ?? InstalledAppInfo.extractPackageName(rawValue);
    final iconBytes = appInfo?.iconBytes;

    return Card(
      clipBehavior: Clip.antiAlias,
      child: ListTile(
        onTap: onCopy,
        leading: iconBytes != null && iconBytes.isNotEmpty
            ? ClipRRect(
                borderRadius: BorderRadius.circular(8),
                child: Image.memory(
                  iconBytes,
                  width: 38,
                  height: 38,
                  fit: BoxFit.cover,
                ),
              )
            : const CircleAvatar(
                radius: 19,
                child: Icon(Icons.android_rounded, size: 22),
              ),
        title: Text(label, style: const TextStyle(fontSize: 12)),
        subtitle: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              appName.isNotEmpty ? appName : rawValue,
              style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
            ),
            if (pkgName.isNotEmpty)
              Text(
                pkgName,
                style: TextStyle(
                  fontFamily: 'monospace',
                  fontSize: 12,
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              ),
          ],
        ),
      ),
    );
  }
}

class _FieldCard extends StatelessWidget {
  const _FieldCard({
    required this.label,
    required this.value,
    required this.onCopy,
  });

  final String label;
  final String value;
  final VoidCallback onCopy;

  @override
  Widget build(BuildContext context) {
    return Card(
      clipBehavior: Clip.antiAlias,
      child: ListTile(
        onTap: onCopy,
        title: Text(label, style: const TextStyle(fontSize: 12)),
        subtitle: Padding(
          padding: const EdgeInsets.only(top: 4),
          child: Text(value, style: const TextStyle(fontSize: 15)),
        ),
      ),
    );
  }
}
