import 'package:flutter/material.dart';

import '../../core/l10n/app_strings.dart';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/state/vault_providers.dart';
import '../../core/vault/vault_models.dart';
import '../vault/item_detail_screen.dart';

class SecurityCenterScreen extends ConsumerStatefulWidget {
  const SecurityCenterScreen({super.key});

  @override
  ConsumerState<SecurityCenterScreen> createState() =>
      _SecurityCenterScreenState();
}

class _SecurityCenterScreenState extends ConsumerState<SecurityCenterScreen> {
  Map<String, int> _breachedCounts = const {};
  bool _checkingBreaches = false;
  String? _breachError;

  Future<void> _runBreachCheck(List<VaultItem> items) async {
    setState(() {
      _checkingBreaches = true;
      _breachError = null;
    });
    try {
      final result = await ref
          .read(securityCenterProvider)
          .checkBreachesKAnonymity(items);
      if (mounted) {
        setState(() {
          _breachedCounts = result;
          _checkingBreaches = false;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _breachError = ui(context, "在线检测不可用（离线或网络受限）: {0}", [e]);
          _checkingBreaches = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final session = ref.watch(vaultSessionProvider);
    final service = ref.watch(securityCenterProvider);
    final report = service.analyzeLocal(
      session.items,
      breachedCounts: _breachedCounts,
    );
    final theme = Theme.of(context);

    final scoreColor = report.securityScore >= 80
        ? Colors.green
        : (report.securityScore >= 55
              ? Colors.orange
              : theme.colorScheme.error);

    return Scaffold(
      appBar: AppBar(title: Text(ui(context, "安全中心"))),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(16, 8, 16, 112),
        children: [
          Card(
            child: Padding(
              padding: const EdgeInsets.all(20),
              child: Row(
                children: [
                  SizedBox(
                    width: 80,
                    height: 80,
                    child: Stack(
                      alignment: Alignment.center,
                      children: [
                        SizedBox(
                          width: 74,
                          height: 74,
                          child: CircularProgressIndicator(
                            value: report.securityScore / 100.0,
                            strokeWidth: 6.5,
                            strokeCap: StrokeCap.round,
                            color: scoreColor,
                            backgroundColor: theme.colorScheme.outlineVariant
                                .withValues(alpha: 0.4),
                          ),
                        ),
                        Text(
                          '${report.securityScore}',
                          style: theme.textTheme.titleLarge?.copyWith(
                            fontWeight: FontWeight.bold,
                            color: scoreColor,
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 20),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          ui(context, "保险库安全评分"),
                          style: theme.textTheme.titleMedium?.copyWith(
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          ui(context, "已分析 {0} 个含密码条目", [report.totalChecked]),
                          style: theme.textTheme.bodySmall,
                        ),
                        const SizedBox(height: 10),
                        FilledButton.tonalIcon(
                          onPressed: _checkingBreaches
                              ? null
                              : () => _runBreachCheck(session.items),
                          icon: _checkingBreaches
                              ? const SizedBox(
                                  width: 16,
                                  height: 16,
                                  child: CircularProgressIndicator(
                                    strokeWidth: 2,
                                  ),
                                )
                              : const Icon(Icons.shield_outlined, size: 18),
                          label: Text(ui(context, "泄露密码检测")),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 8),
          Text(
            ui(
              context,
              "隐私保障：泄露检测采用 k-Anonymity 协议，仅发送 SHA-1 前 5 位哈希前缀，绝不上传完整密码。",
            ),
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
            ),
          ),
          if (_breachError != null) ...[
            const SizedBox(height: 8),
            Text(
              _breachError!,
              style: TextStyle(color: theme.colorScheme.error),
            ),
          ],
          const SizedBox(height: 16),
          _AuditSection(
            title: ui(context, "弱密码 ({0})", [report.weakItems.length]),
            icon: Icons.warning_amber_rounded,
            color: Colors.orange,
            items: report.weakItems,
          ),
          _AuditSection(
            title: ui(context, "重复使用密码 ({0})", [report.reusedItemCount]),
            icon: Icons.copy_all_rounded,
            color: Colors.deepOrange,
            items: report.reusedGroups.expand((g) => g).toList(),
          ),
          _AuditSection(
            title: ui(context, "长期未更新 (>180天) ({0})", [
              report.staleItems.length,
            ]),
            icon: Icons.history_toggle_off_rounded,
            color: Colors.blueGrey,
            items: report.staleItems,
          ),
          _AuditSection(
            title: ui(context, "疑似已泄露密码 ({0})", [report.breachedCounts.length]),
            icon: Icons.gpp_bad_rounded,
            color: theme.colorScheme.error,
            items: session.items
                .where((i) => report.breachedCounts.containsKey(i.id))
                .toList(),
            subtitleBuilder: (item) => ui(context, "公开泄露库出现 {0} 次，请立即更换！", [
              report.breachedCounts[item.id],
            ]),
          ),
        ],
      ),
    );
  }
}

class _AuditSection extends StatelessWidget {
  const _AuditSection({
    required this.title,
    required this.icon,
    required this.color,
    required this.items,
    this.subtitleBuilder,
  });

  final String title;
  final IconData icon;
  final Color color;
  final List<VaultItem> items;
  final String Function(VaultItem)? subtitleBuilder;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Card(
        clipBehavior: Clip.antiAlias,
        child: ExpansionTile(
          shape: const Border(),
          collapsedShape: const Border(),
          leading: Icon(icon, color: color),
          title: Text(title),
          children: items.isEmpty
              ? [ListTile(dense: true, title: Text(ui(context, "未发现风险项")))]
              : items
                    .map(
                      (item) => ListTile(
                        dense: true,
                        title: Text(item.payload.title),
                        subtitle: Text(
                          subtitleBuilder != null
                              ? subtitleBuilder!(item)
                              : (item.payload.username.isEmpty
                                    ? ui(context, item.type.labelZh)
                                    : item.payload.username),
                        ),
                        trailing: const Icon(Icons.chevron_right_rounded),
                        onTap: () {
                          Navigator.of(context)
                              .push(ItemDetailScreen.route(context, item.id));
                        },
                      ),
                    )
                    .toList(),
        ),
      ),
    );
  }
}
