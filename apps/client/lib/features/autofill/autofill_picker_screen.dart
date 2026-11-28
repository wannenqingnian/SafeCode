import 'package:flutter/material.dart';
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
  bool _bindAppOnFill = true;
  bool _showAllEntries = false;

  @override
  void initState() {
    super.initState();
    final pkg = widget.request.packageName;
    if (pkg.isNotEmpty) {
      ref.read(androidSecurityProvider).prefetchIconsForPackages([pkg]).then(
        (updated) {
          if (updated && mounted) setState(() {});
        },
      );
    }
  }

  static String _stripWww(String host) =>
      host.toLowerCase().replaceFirst(RegExp(r'^www\.'), '');

  bool _matchesRequest(VaultItem item) {
    final pkg = widget.request.packageName.trim().toLowerCase();
    final domain = widget.request.webDomain.trim().toLowerCase();
    if (domain.isNotEmpty) {
      return item.payload.urls.any((value) {
        final url = value.trim();
        if (url.isEmpty) return false;
        final uri = Uri.tryParse(url.contains('://') ? url : 'https://$url');
        return uri != null &&
            uri.scheme == 'https' &&
            uri.userInfo.isEmpty &&
            uri.port == 443 &&
            _stripWww(uri.host) == _stripWww(domain);
      });
    }
    if (pkg.isEmpty) return false;
    final matchedAppField = item.payload.customFields.any(
      (field) =>
          field.fieldType == 'app' &&
          InstalledAppInfo.extractPackageName(field.value).toLowerCase() == pkg,
    );
    if (matchedAppField) return true;
    return item.payload.urls.any(
      (url) => InstalledAppInfo.extractPackageName(url).toLowerCase() == pkg,
    );
  }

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
    final security = ref.read(androidSecurityProvider);
    final pkg = widget.request.packageName.trim();
    final domain = widget.request.webDomain.trim().toLowerCase();
    final isWebsite = domain.isNotEmpty;

    // 若用户从“全部条目”中手动选择了未绑定的条目，且开启自动绑定，则自动写入应用包名或网址便于下次按包名/域名直接命中
    if (!alreadyMatched && _bindAppOnFill) {
      if (isWebsite) {
        final normalizedUrl = 'https://$domain';
        final hasUrl = item.payload.urls.any((u) {
          final uri = Uri.tryParse(u.contains('://') ? u : 'https://$u');
          return uri != null && _stripWww(uri.host) == _stripWww(domain);
        });
        if (!hasUrl) {
          await ref.read(vaultSessionProvider.notifier).updateItem(
                item.copyWith(
                  payload: item.payload.copyWith(
                    urls: [...item.payload.urls, normalizedUrl],
                  ),
                ),
              );
        }
      } else if (pkg.isNotEmpty) {
        final appInfo = security.findCachedApp(pkg);
        final display = appInfo?.displayValue ?? pkg;
        final hasApp = item.payload.customFields.any(
          (cf) =>
              cf.fieldType == 'app' &&
              InstalledAppInfo.extractPackageName(cf.value).toLowerCase() ==
                  pkg.toLowerCase(),
        );
        if (!hasApp) {
          final updatedFields = [
            ...item.payload.customFields,
            CustomField(
              id: _uuid.v4(),
              label: '应用程序',
              value: display,
              isProtected: false,
              fieldType: 'app',
            ),
          ];
          await ref.read(vaultSessionProvider.notifier).updateItem(
                item.copyWith(
                  payload: item.payload.copyWith(customFields: updatedFields),
                ),
              );
        }
      }
    }

    // 若开启「自动填充后复制动态口令」，且条目含有效 2FA，则自动计算并复制到剪贴板
    if (ref.read(appThemeProvider).autofillCopyTotp &&
        item.payload.totpUri.isNotEmpty) {
      final cfg = TotpConfig.tryParse(item.payload.totpUri);
      if (cfg != null) {
        final code = await TotpEngine.generateCode(cfg);
        await security.copySensitive(code);
      }
    }

    final username = item.payload.username.isNotEmpty
        ? item.payload.username
        : item.payload.email;
    await security.completeAutofill(
      username: username,
      password: item.payload.password,
      title: item.payload.title,
    );
    if (mounted && Navigator.of(context).canPop()) {
      Navigator.of(context).pop();
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final security = ref.watch(androidSecurityProvider);
    final activeItems = ref
        .watch(vaultSessionProvider)
        .items
        .where((i) => !i.isDeleted)
        .toList();
    final items = activeItems.where((i) => i.payload.allowAutofill).toList();
    final disabledCount = activeItems.length - items.length;

    final pkg = widget.request.packageName.trim();
    final targetApp = pkg.isNotEmpty ? security.findCachedApp(pkg) : null;
    final isWebsite = widget.request.webDomain.trim().isNotEmpty;
    final targetLabel = isWebsite
        ? widget.request.webDomain.trim()
        : (targetApp?.label ?? pkg);

    final q = _query.trim().toLowerCase();
    final filtered = items.where((i) => _matchesSearch(i, q)).toList();

    final matched = filtered.where(_matchesRequest).toList();
    final others = (!_showAllEntries && q.isEmpty)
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
                child: ColoredBox(
                  color: Colors.black.withValues(alpha: 0.28),
                ),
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
                                                : 'SafeCode 自动填充',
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
                                                .colorScheme.secondaryContainer,
                                            borderRadius:
                                                BorderRadius.circular(6),
                                          ),
                                          child: Text(
                                            isWebsite ? '按域名匹配' : '按包名匹配',
                                            style: theme.textTheme.labelSmall
                                                ?.copyWith(
                                              color: theme.colorScheme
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
                                        style:
                                            theme.textTheme.bodySmall?.copyWith(
                                          fontFamily: 'monospace',
                                          color: theme
                                              .colorScheme.onSurfaceVariant,
                                        ),
                                      ),
                                  ],
                                ),
                              ),
                              IconButton(
                                tooltip: '关闭',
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
                              decoration: const InputDecoration(
                                prefixIcon: Icon(Icons.search_rounded),
                                hintText: '搜索条目名称、账号、网址或应用包名...',
                                border: OutlineInputBorder(),
                                isDense: true,
                              ),
                            ),
                          ),
                        if ((isWebsite || pkg.isNotEmpty) &&
                            _showAllEntries &&
                            others.isNotEmpty)
                          CheckboxListTile(
                            dense: true,
                            value: _bindAppOnFill,
                            onChanged: (v) =>
                                setState(() => _bindAppOnFill = v ?? true),
                            title: Text(
                              isWebsite
                                  ? '填充后自动将此网站域名绑定到所选条目'
                                  : '填充后自动将此应用包名绑定到所选条目',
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
                                    '已按单条设置隐藏 $disabledCount 条关闭自动填充的密码',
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
                                          ? '没有严格匹配此网站的条目，可手动选择并自动绑定域名'
                                          : pkg.isNotEmpty
                                              ? '暂无绑定包名 $pkg 的账号\n可从全部条目中选择并自动绑定，下次将直接命中'
                                              : disabledCount > 0
                                                  ? '当前没有允许自动填充的匹配条目\n可在对应密码详情或编辑页重新开启「允许自动填充」'
                                                  : '暂无可用于自动填充的条目',
                                      textAlign: TextAlign.center,
                                      style:
                                          theme.textTheme.bodyMedium?.copyWith(
                                        color:
                                            theme.colorScheme.onSurfaceVariant,
                                      ),
                                    ),
                                    if (!_showAllEntries && items.isNotEmpty) ...[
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
                                            '从全部条目中选择并绑定 (${items.length})',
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
                                          '匹配${isWebsite ? '此网站' : '此应用'}的账号 (${matched.length})',
                                          style: theme.textTheme.labelLarge
                                              ?.copyWith(
                                            color: theme.colorScheme.primary,
                                            fontWeight: FontWeight.w600,
                                          ),
                                        ),
                                      ),
                                      for (final item in matched)
                                        ListTile(
                                          leading: CircleAvatar(
                                            backgroundColor: theme
                                                .colorScheme.primaryContainer,
                                            child: Icon(
                                              item.type.icon,
                                              size: 20,
                                              color: theme.colorScheme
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
                                          '其他条目 (${others.length})',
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
                                    if (!_showAllEntries &&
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
                                            '未找到？从全部条目中选择 (${items.length - matched.length})',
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
