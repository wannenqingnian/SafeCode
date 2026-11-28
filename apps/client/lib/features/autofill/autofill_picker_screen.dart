import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:uuid/uuid.dart';

import '../../core/crypto/totp_engine.dart';
import '../../core/security/android_security_service.dart';
import '../../core/state/vault_providers.dart';
import '../../core/vault/vault_models.dart';

/// Android 系统自动填充凭据选择页：
/// 优先匹配已绑定该应用包名（app 字段）或网站域名（urls）的密码条目，点击即回填。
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
  bool _showAllOnWebsite = false;

  @override
  void initState() {
    super.initState();
    ref.read(androidSecurityProvider).getInstalledApps().then((_) {
      if (mounted) setState(() {});
    });
  }

  static String _stripWww(String host) =>
      host.toLowerCase().replaceFirst(RegExp(r'^www\.'), '');

  bool _matchesRequest(VaultItem item) {
    final pkg = widget.request.packageName.toLowerCase();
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
    return pkg.isNotEmpty &&
        item.payload.customFields.any(
          (field) =>
              field.fieldType == 'app' &&
              InstalledAppInfo.extractPackageName(field.value).toLowerCase() ==
                  pkg,
        );
  }

  Future<void> _fillItem(VaultItem item, {required bool alreadyMatched}) async {
    final security = ref.read(androidSecurityProvider);
    final pkg = widget.request.packageName;
    final domain = widget.request.webDomain.trim().toLowerCase();
    final isWebsite = domain.isNotEmpty;

    // 若用户从“其他条目”中手动选择了未绑定的条目，且开启自动绑定，则自动追加应用包名或网址便于下次直接匹配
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
              InstalledAppInfo.extractPackageName(cf.value) == pkg,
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
    if (mounted) {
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

    final targetApp = widget.request.packageName.isNotEmpty
        ? security.findCachedApp(widget.request.packageName)
        : null;
    final isWebsite = widget.request.webDomain.isNotEmpty;
    final targetLabel = isWebsite
        ? widget.request.webDomain
        : targetApp?.label ?? widget.request.packageName;

    final q = _query.trim().toLowerCase();
    final filtered = q.isEmpty
        ? items
        : items
            .where((i) =>
                i.payload.title.toLowerCase().contains(q) ||
                i.payload.username.toLowerCase().contains(q) ||
                i.payload.email.toLowerCase().contains(q))
            .toList();

    final matched = filtered.where(_matchesRequest).toList();
    final others = (isWebsite && !_showAllOnWebsite && q.isEmpty)
        ? const <VaultItem>[]
        : filtered.where((i) => !_matchesRequest(i)).toList();

    return Scaffold(
      appBar: AppBar(
        title: const Text('自动填充'),
        leading: IconButton(
          icon: const Icon(Icons.close_rounded),
          onPressed: () async {
            await security.cancelAutofill();
            if (context.mounted) Navigator.of(context).pop();
          },
        ),
      ),
      body: Column(
        children: [
          Container(
            margin: const EdgeInsets.fromLTRB(16, 8, 16, 8),
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: theme.colorScheme.surfaceContainerHighest,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Row(
              children: [
                if (targetApp?.iconBytes != null &&
                    targetApp!.iconBytes!.isNotEmpty)
                  ClipRRect(
                    borderRadius: BorderRadius.circular(8),
                    child: Image.memory(
                      targetApp.iconBytes!,
                      width: 36,
                      height: 36,
                      fit: BoxFit.cover,
                    ),
                  )
                else
                  const CircleAvatar(
                    radius: 18,
                    child: Icon(Icons.apps_rounded, size: 20),
                  ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        targetLabel,
                        style: theme.textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                      if (widget.request.packageName.isNotEmpty)
                        Text(
                          widget.request.packageName,
                          style: theme.textTheme.bodySmall?.copyWith(
                            fontFamily: 'monospace',
                          ),
                        ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
            child: TextField(
              onChanged: (v) => setState(() => _query = v),
              decoration: const InputDecoration(
                prefixIcon: Icon(Icons.search_rounded),
                hintText: '搜索条目...',
                border: OutlineInputBorder(),
                isDense: true,
              ),
            ),
          ),
          if ((isWebsite || widget.request.packageName.isNotEmpty) &&
              matched.isEmpty &&
              others.isNotEmpty)
            CheckboxListTile(
              dense: true,
              value: _bindAppOnFill,
              onChanged: (v) => setState(() => _bindAppOnFill = v ?? true),
              title: Text(
                isWebsite
                    ? '填充后自动将此网站关联到所选条目'
                    : '填充后自动将此应用关联到所选条目',
              ),
            ),
          if (disabledCount > 0)
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 4, 16, 4),
              child: Row(
                children: [
                  Icon(
                    Icons.visibility_off_outlined,
                    size: 16,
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
                ? Center(
                    child: Padding(
                      padding: const EdgeInsets.all(24),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Text(
                            isWebsite
                                ? '没有严格匹配此网站的条目，可直接搜索或手动选择并关联'
                                : disabledCount > 0
                                    ? '当前没有允许自动填充的匹配条目\n可在对应密码详情或编辑页重新开启「允许自动填充」'
                                    : '暂无可用于自动填充的条目',
                            textAlign: TextAlign.center,
                            style: theme.textTheme.bodyMedium?.copyWith(
                              color: theme.colorScheme.onSurfaceVariant,
                            ),
                          ),
                          if (isWebsite && !_showAllOnWebsite && items.isNotEmpty) ...[
                            const SizedBox(height: 14),
                            FilledButton.tonalIcon(
                              onPressed: () =>
                                  setState(() => _showAllOnWebsite = true),
                              icon: const Icon(Icons.search_rounded, size: 18),
                              label: Text('从全部条目中选择 (${items.length})'),
                            ),
                          ],
                        ],
                      ),
                    ),
                  )
                : ListView(
                    children: [
                if (matched.isNotEmpty) ...[
                  Padding(
                    padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
                    child: Text(
                      '匹配${isWebsite ? '此网站' : '此应用'}的账号 (${matched.length})',
                      style: theme.textTheme.labelLarge?.copyWith(
                        color: theme.colorScheme.primary,
                      ),
                    ),
                  ),
                  for (final item in matched)
                    ListTile(
                      leading: CircleAvatar(
                        backgroundColor: theme.colorScheme.primaryContainer,
                        child: Icon(item.type.icon, size: 20),
                      ),
                      title: Text(item.payload.title),
                      subtitle: Text(
                        item.payload.username.isNotEmpty
                            ? item.payload.username
                            : item.payload.email,
                      ),
                      trailing: const Icon(Icons.bolt_rounded),
                      onTap: () => _fillItem(item, alreadyMatched: true),
                    ),
                ],
                if (others.isNotEmpty) ...[
                  Padding(
                    padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
                    child: Text(
                      '其他条目 (${others.length})',
                      style: theme.textTheme.labelLarge,
                    ),
                  ),
                  for (final item in others)
                    ListTile(
                      leading: CircleAvatar(
                        child: Icon(item.type.icon, size: 20),
                      ),
                      title: Text(item.payload.title),
                      subtitle: Text(
                        item.payload.username.isNotEmpty
                            ? item.payload.username
                            : item.payload.email,
                      ),
                      onTap: () => _fillItem(item, alreadyMatched: false),
                    ),
                ],
                if (isWebsite && !_showAllOnWebsite && q.isEmpty && items.length > matched.length)
                  Padding(
                    padding: const EdgeInsets.fromLTRB(16, 12, 16, 20),
                    child: OutlinedButton.icon(
                      onPressed: () => setState(() => _showAllOnWebsite = true),
                      icon: const Icon(Icons.list_alt_rounded, size: 18),
                      label: Text('未找到？显示全部条目 (${items.length - matched.length})'),
                    ),
                  ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
