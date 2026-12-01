import 'package:flutter/material.dart';

import '../../core/l10n/app_strings.dart';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:uuid/uuid.dart';

import '../../core/crypto/totp_engine.dart';
import '../../core/security/android_security_service.dart';
import '../../core/state/vault_providers.dart';
import '../../core/vault/vault_models.dart';

/// Android 系统自动填充凭据抽屉页：
/// 默认严格按当前应用包名（app 字段 / androidapp:// URL）或网站 HTTPS 域名精准匹配，
/// 点击即回填；仅在用户主动展开“全部条目”时提供搜索与手动绑定。
class AutofillPickerScreen extends ConsumerStatefulWidget {
  const AutofillPickerScreen({super.key, required this.request});

  final AutofillRequestInfo request;

  @override
  ConsumerState<AutofillPickerScreen> createState() =>
      _AutofillPickerScreenState();
}

class _AutofillPickerScreenState extends ConsumerState<AutofillPickerScreen> {
  static const _uuid = Uuid();
  String _query = '';
  bool _bindAppOnFill = false;
  bool _showAllEntries = false;
  bool _filling = false;

  @override
  void initState() {
    super.initState();
    final pkg = widget.request.packageName;
    if (pkg.isNotEmpty) {
      ref.read(androidSecurityProvider).prefetchIconsForPackages([pkg]).then((
        updated,
      ) {
        if (updated && mounted) setState(() {});
      });
    }
  }

  bool _matchesRequest(VaultItem item) => widget.request.matchesItem(item);

  bool _matchesSearch(VaultItem item, String q) {
    if (q.isEmpty) return true;
    if (item.payload.title.toLowerCase().contains(q) ||
        item.payload.username.toLowerCase().contains(q) ||
        item.payload.email.toLowerCase().contains(q)) {
      return true;
    }
    if (item.payload.urls.any((u) => u.toLowerCase().contains(q))) {
      return true;
    }
    return item.payload.customFields.any(
      (f) => f.fieldType == 'app' && f.value.toLowerCase().contains(q),
    );
  }

  Future<void> _dismiss() async {
    await ref.read(androidSecurityProvider).cancelAutofill();
    if (mounted && Navigator.of(context).canPop()) {
      Navigator.of(context).pop();
    }
  }

  Future<void> _fillItem(VaultItem item, {required bool alreadyMatched}) async {
    if (_filling) return;
    _filling = true;
    try {
      final security = ref.read(androidSecurityProvider);
      final pkg = widget.request.packageName.trim();
      final isWebsite = widget.request.webDomain.trim().isNotEmpty;
      if (isWebsite && !_matchesRequest(item)) return;
      if (!isWebsite) {
        final allowed = await showDialog<bool>(
          context: context,
          builder: (context) => AlertDialog(
            title: Text(ui(context, "确认填充应用账号")),
            content: Text(
              ui(context, "向应用 {0} 填充「{1}」的凭据？", [pkg, item.payload.title]),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(context, false),
                child: Text(ui(context, "取消")),
              ),
              FilledButton(
                onPressed: () => Navigator.pop(context, true),
                child: Text(ui(context, "填充")),
              ),
            ],
          ),
        );
        if (allowed != true || !mounted) return;
      }

      if (!isWebsite && !alreadyMatched && _bindAppOnFill && pkg.isNotEmpty) {
        await ref
            .read(vaultSessionProvider.notifier)
            .updateItem(
              item.copyWith(
                payload: item.payload.copyWith(
                  customFields: [
                    ...item.payload.customFields,
                    CustomField(
                      id: _uuid.v4(),
                      label: '应用程序',
                      value: security.findCachedApp(pkg)?.displayValue ?? pkg,
                      isProtected: false,
                      fieldType: 'app',
                    ),
                  ],
                ),
              ),
            );
      }
      final request = widget.request;
      final username = item.payload.username.isNotEmpty
          ? item.payload.username
          : item.payload.email;
      final totp =
          request.needsPassword && ref.read(appThemeProvider).autofillCopyTotp
          ? TotpConfig.tryParse(item.payload.totpUri)
          : null;
      final filled = await security.completeAutofill(
        username: request.needsUsername ? username : '',
        password: request.needsPassword ? item.payload.password : '',
        title: item.payload.title,
        totpCode: totp == null ? null : await TotpEngine.generateCode(totp),
      );
      if (!mounted) return;
      if (!filled) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(ui(context, "未能填充。请返回登录页，重新点击登录框。"))),
        );
        return;
      }

      if (mounted && Navigator.of(context).canPop()) {
        Navigator.of(context).pop();
      }
    } finally {
      _filling = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final security = ref.watch(androidSecurityProvider);
    final activeItems = ref
        .watch(vaultSessionProvider)
        .items
        .where((i) => !i.isDeleted && !i.payload.isArchived)
        .toList();
    final request = widget.request;
    final allowedItems = activeItems.where((i) => i.payload.allowAutofill);
    final disabledCount = activeItems.length - allowedItems.length;
    final items = allowedItems.where((i) {
      if (request.needsPassword) return i.payload.password.isNotEmpty;
      return request.needsUsername &&
          (i.payload.username.isNotEmpty || i.payload.email.isNotEmpty);
    }).toList();

    final pkg = widget.request.packageName.trim();
    final targetApp = pkg.isNotEmpty ? security.findCachedApp(pkg) : null;
    final isWebsite = widget.request.webDomain.trim().isNotEmpty;
    final targetLabel = isWebsite
        ? widget.request.webDomain.trim()
        : (targetApp?.label ?? pkg);

    final q = _query.trim().toLowerCase();
    final filtered = items.where((i) => _matchesSearch(i, q)).toList();

    final matched = filtered.where(_matchesRequest).toList();
    final others = (isWebsite || (!_showAllEntries && q.isEmpty))
        ? const <VaultItem>[]
        : filtered.where((i) => !_matchesRequest(i)).toList();

    return PopScope(
      canPop: false,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) _dismiss();
      },
      child: Scaffold(
        backgroundColor: Colors.transparent,
        body: Stack(
          children: [
            // 顶部半透明遮罩：点击空白处即可收起抽屉并取消自动填充
            Positioned.fill(
              child: GestureDetector(
                behavior: HitTestBehavior.opaque,
                onTap: _dismiss,
                child: ColoredBox(color: Colors.black.withValues(alpha: 0.28)),
              ),
            ),
            // 底部抽屉面板
            DraggableScrollableSheet(
              initialChildSize: matched.isNotEmpty ? 0.52 : 0.56,
              minChildSize: 0.34,
              maxChildSize: 0.90,
              snap: true,
              snapSizes: const [0.52, 0.88],
              builder: (ctx, scrollController) {
                return Material(
                  color: theme.colorScheme.surface,
                  elevation: 16,
                  borderRadius: const BorderRadius.vertical(
                    top: Radius.circular(24),
                  ),
                  clipBehavior: Clip.antiAlias,
                  child: SafeArea(
                    top: false,
                    child: Column(
                      children: [
                        // 顶部拖拽指示条
                        Padding(
                          padding: const EdgeInsets.only(top: 10, bottom: 4),
                          child: Container(
                            width: 38,
                            height: 4,
                            decoration: BoxDecoration(
                              color: theme.colorScheme.outlineVariant,
                              borderRadius: BorderRadius.circular(2),
                            ),
                          ),
                        ),
                        // 抽屉标题栏
                        Padding(
                          padding: const EdgeInsets.fromLTRB(16, 4, 8, 8),
                          child: Row(
                            children: [
                              if (!isWebsite &&
                                  targetApp?.iconBytes != null &&
                                  targetApp!.iconBytes!.isNotEmpty)
                                ClipRRect(
                                  borderRadius: BorderRadius.circular(10),
                                  child: Image.memory(
                                    targetApp.iconBytes!,
                                    width: 36,
                                    height: 36,
                                    fit: BoxFit.cover,
                                  ),
                                )
                              else
                                CircleAvatar(
                                  radius: 18,
                                  backgroundColor:
                                      theme.colorScheme.primaryContainer,
                                  child: Icon(
                                    isWebsite
                                        ? Icons.language_rounded
                                        : Icons.apps_rounded,
                                    size: 20,
                                    color: theme.colorScheme.onPrimaryContainer,
                                  ),
                                ),
                              const SizedBox(width: 12),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Row(
                                      children: [
                                        Flexible(
                                          child: Text(
                                            targetLabel.isNotEmpty
                                                ? targetLabel
                                                : ui(ctx, "SafeCode 自动填充"),
                                            maxLines: 1,
                                            overflow: TextOverflow.ellipsis,
                                            style: theme.textTheme.titleSmall
                                                ?.copyWith(
                                                  fontWeight: FontWeight.w700,
                                                ),
                                          ),
                                        ),
                                        const SizedBox(width: 6),
                                        Container(
                                          padding: const EdgeInsets.symmetric(
                                            horizontal: 6,
                                            vertical: 2,
                                          ),
                                          decoration: BoxDecoration(
                                            color: theme
                                                .colorScheme
                                                .secondaryContainer,
                                            borderRadius: BorderRadius.circular(
                                              6,
                                            ),
                                          ),
                                          child: Text(
                                            isWebsite
                                                ? ui(ctx, "按域名匹配")
                                                : ui(ctx, "按包名匹配"),
                                            style: theme.textTheme.labelSmall
                                                ?.copyWith(
                                                  color: theme
                                                      .colorScheme
                                                      .onSecondaryContainer,
                                                  fontSize: 10,
                                                ),
                                          ),
                                        ),
                                      ],
                                    ),
                                    if (pkg.isNotEmpty)
                                      Text(
                                        pkg,
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: theme.textTheme.bodySmall
                                            ?.copyWith(
                                              fontFamily: 'monospace',
                                              color: theme
                                                  .colorScheme
                                                  .onSurfaceVariant,
                                            ),
                                      ),
                                  ],
                                ),
                              ),
                              IconButton(
                                tooltip: ui(ctx, "关闭"),
                                icon: const Icon(Icons.close_rounded),
                                onPressed: _dismiss,
                              ),
                            ],
                          ),
                        ),
                        const Divider(height: 1),
                        if (_showAllEntries)
                          Padding(
                            padding: const EdgeInsets.fromLTRB(16, 10, 16, 4),
                            child: TextField(
                              onChanged: (v) => setState(() => _query = v),
                              decoration: InputDecoration(
                                prefixIcon: Icon(Icons.search_rounded),
                                hintText: ui(ctx, "搜索条目名称、账号、网址或应用包名..."),
                                border: OutlineInputBorder(),
                                isDense: true,
                              ),
                            ),
                          ),
                        if (!isWebsite &&
                            pkg.isNotEmpty &&
                            _showAllEntries &&
                            others.isNotEmpty)
                          CheckboxListTile(
                            dense: true,
                            value: _bindAppOnFill,
                            onChanged: (v) =>
                                setState(() => _bindAppOnFill = v ?? false),
                            title: Text(
                              ui(ctx, "填充后将此应用包名绑定到所选条目"),
                              style: theme.textTheme.bodySmall,
                            ),
                          ),
                        if (disabledCount > 0)
                          Padding(
                            padding: const EdgeInsets.fromLTRB(16, 6, 16, 2),
                            child: Row(
                              children: [
                                Icon(
                                  Icons.visibility_off_outlined,
                                  size: 15,
                                  color: theme.colorScheme.onSurfaceVariant,
                                ),
                                const SizedBox(width: 6),
                                Expanded(
                                  child: Text(
                                    ui(ctx, "已按单条设置隐藏 {0} 条关闭自动填充的密码", [
                                      disabledCount,
                                    ]),
                                    style: theme.textTheme.bodySmall?.copyWith(
                                      color: theme.colorScheme.onSurfaceVariant,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          ),
                        Expanded(
                          child: matched.isEmpty && others.isEmpty
                              ? ListView(
                                  controller: scrollController,
                                  padding: const EdgeInsets.all(24),
                                  children: [
                                    Icon(
                                      isWebsite
                                          ? Icons.public_off_rounded
                                          : Icons.link_off_rounded,
                                      size: 40,
                                      color: theme.colorScheme.onSurfaceVariant,
                                    ),
                                    const SizedBox(height: 12),
                                    Text(
                                      isWebsite
                                          ? ui(ctx, "没有严格匹配此网站的条目，可手动选择并自动绑定域名")
                                          : pkg.isNotEmpty
                                          ? ui(
                                              ctx,
                                              "暂无绑定包名 {0} 的账号\n可从全部条目中选择并自动绑定，下次将直接命中",
                                              [pkg],
                                            )
                                          : disabledCount > 0
                                          ? ui(
                                              ctx,
                                              "当前没有允许自动填充的匹配条目\n可在对应密码详情或编辑页重新开启「允许自动填充」",
                                            )
                                          : ui(ctx, "暂无可用于自动填充的条目"),
                                      textAlign: TextAlign.center,
                                      style: theme.textTheme.bodyMedium
                                          ?.copyWith(
                                            color: theme
                                                .colorScheme
                                                .onSurfaceVariant,
                                          ),
                                    ),
                                    if (!isWebsite &&
                                        !_showAllEntries &&
                                        items.isNotEmpty) ...[
                                      const SizedBox(height: 16),
                                      Center(
                                        child: FilledButton.tonalIcon(
                                          onPressed: () => setState(
                                            () => _showAllEntries = true,
                                          ),
                                          icon: const Icon(
                                            Icons.list_alt_rounded,
                                            size: 18,
                                          ),
                                          label: Text(
                                            ui(ctx, "从全部条目中选择并绑定 ({0})", [
                                              items.length,
                                            ]),
                                          ),
                                        ),
                                      ),
                                    ],
                                  ],
                                )
                              : ListView(
                                  controller: scrollController,
                                  padding: const EdgeInsets.only(bottom: 16),
                                  children: [
                                    if (matched.isNotEmpty) ...[
                                      Padding(
                                        padding: const EdgeInsets.fromLTRB(
                                          16,
                                          12,
                                          16,
                                          4,
                                        ),
                                        child: Text(
                                          ui(ctx, "匹配{0}的账号 ({1})", [
                                            isWebsite
                                                ? ui(ctx, "此网站")
                                                : ui(ctx, "此应用"),
                                            matched.length,
                                          ]),
                                          style: theme.textTheme.labelLarge
                                              ?.copyWith(
                                                color:
                                                    theme.colorScheme.primary,
                                                fontWeight: FontWeight.w600,
                                              ),
                                        ),
                                      ),
                                      for (final item in matched)
                                        ListTile(
                                          leading: CircleAvatar(
                                            backgroundColor: theme
                                                .colorScheme
                                                .primaryContainer,
                                            child: Icon(
                                              item.type.icon,
                                              size: 20,
                                              color: theme
                                                  .colorScheme
                                                  .onPrimaryContainer,
                                            ),
                                          ),
                                          title: Text(item.payload.title),
                                          subtitle: Text(
                                            item.payload.username.isNotEmpty
                                                ? item.payload.username
                                                : item.payload.email,
                                          ),
                                          trailing: const Icon(
                                            Icons.bolt_rounded,
                                          ),
                                          onTap: () => _fillItem(
                                            item,
                                            alreadyMatched: true,
                                          ),
                                        ),
                                    ],
                                    if (others.isNotEmpty) ...[
                                      Padding(
                                        padding: const EdgeInsets.fromLTRB(
                                          16,
                                          12,
                                          16,
                                          4,
                                        ),
                                        child: Text(
                                          ui(ctx, "其他条目 ({0})", [
                                            others.length,
                                          ]),
                                          style: theme.textTheme.labelLarge,
                                        ),
                                      ),
                                      for (final item in others)
                                        ListTile(
                                          leading: CircleAvatar(
                                            child: Icon(
                                              item.type.icon,
                                              size: 20,
                                            ),
                                          ),
                                          title: Text(item.payload.title),
                                          subtitle: Text(
                                            item.payload.username.isNotEmpty
                                                ? item.payload.username
                                                : item.payload.email,
                                          ),
                                          onTap: () => _fillItem(
                                            item,
                                            alreadyMatched: false,
                                          ),
                                        ),
                                    ],
                                    if (!isWebsite &&
                                        !_showAllEntries &&
                                        q.isEmpty &&
                                        items.length > matched.length)
                                      Padding(
                                        padding: const EdgeInsets.fromLTRB(
                                          16,
                                          10,
                                          16,
                                          8,
                                        ),
                                        child: OutlinedButton.icon(
                                          onPressed: () => setState(
                                            () => _showAllEntries = true,
                                          ),
                                          icon: const Icon(
                                            Icons.list_alt_rounded,
                                            size: 18,
                                          ),
                                          label: Text(
                                            ui(ctx, "未找到？从全部条目中选择 ({0})", [
                                              items.length - matched.length,
                                            ]),
                                          ),
                                        ),
                                      ),
                                  ],
                                ),
                        ),
                      ],
                    ),
                  ),
                );
              },
            ),
          ],
        ),
      ),
    );
  }
}
