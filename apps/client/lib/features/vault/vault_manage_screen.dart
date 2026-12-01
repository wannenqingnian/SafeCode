import 'package:flutter/material.dart';

import '../../core/l10n/app_strings.dart';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/state/vault_providers.dart';

/// 多保险库、文件夹与标签管理页面
class VaultManageScreen extends ConsumerWidget {
  const VaultManageScreen({super.key, this.initialTabIndex = 0});

  final int initialTabIndex;

  Future<String?> _promptText(
    BuildContext context,
    String title, {
    String initial = '',
  }) async {
    final ctrl = TextEditingController(text: initial);
    final res = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(title),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          decoration: const InputDecoration(border: OutlineInputBorder()),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: Text(ui(ctx, "取消")),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(ctrl.text.trim()),
            child: Text(ui(ctx, "确定")),
          ),
        ],
      ),
    );
    ctrl.dispose();
    return res;
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final session = ref.watch(vaultSessionProvider);
    final repo = ref.watch(vaultRepositoryProvider);
    final tagCounts = repo.isUnlocked ? repo.listTagCounts() : <String, int>{};

    return DefaultTabController(
      length: 3,
      initialIndex: initialTabIndex.clamp(0, 2),
      child: Scaffold(
        appBar: AppBar(
          title: Text(ui(context, "保险库与分类管理")),
          bottom: TabBar(
            tabs: [
              Tab(text: ui(context, "多保险库")),
              Tab(text: ui(context, "自定义分类")),
              Tab(text: ui(context, "标签")),
            ],
          ),
        ),
        body: TabBarView(
          children: [
            // 1. 多保险库
            ListView(
              padding: const EdgeInsets.all(16),
              children: [
                FilledButton.tonalIcon(
                  onPressed: () async {
                    final name = await _promptText(
                      context,
                      ui(context, "新建保险库名称"),
                    );
                    if (name != null && name.isNotEmpty) {
                      await repo.createVault(name);
                      ref.read(vaultSessionProvider.notifier).refreshAll();
                    }
                  },
                  icon: const Icon(Icons.add_rounded),
                  label: Text(ui(context, "新建保险库")),
                ),
                const SizedBox(height: 12),
                for (final v in session.vaults)
                  Card(
                    elevation: 0,
                    child: ListTile(
                      leading: Icon(
                        v.isDefault
                            ? Icons.verified_user_rounded
                            : Icons.folder_special_rounded,
                      ),
                      title: Text(v.name),
                      subtitle: Text(
                        v.isDefault
                            ? ui(context, "默认保险库")
                            : ui(context, "自定义保险库"),
                      ),
                      trailing: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          IconButton(
                            icon: const Icon(Icons.edit_outlined),
                            onPressed: () async {
                              final name = await _promptText(
                                context,
                                ui(context, "重命名保险库"),
                                initial: v.name,
                              );
                              if (name != null && name.isNotEmpty) {
                                await repo.renameVault(v.id, name);
                                ref
                                    .read(vaultSessionProvider.notifier)
                                    .refreshAll();
                              }
                            },
                          ),
                          if (!v.isDefault)
                            IconButton(
                              icon: const Icon(Icons.delete_outline_rounded),
                              onPressed: () async {
                                await repo.deleteVault(v.id);
                                ref
                                    .read(vaultSessionProvider.notifier)
                                    .refreshAll();
                              },
                            ),
                        ],
                      ),
                    ),
                  ),
              ],
            ),
            // 2. 文件夹
            ListView(
              padding: const EdgeInsets.all(16),
              children: [
                FilledButton.tonalIcon(
                  onPressed: () async {
                    if (session.vaults.isEmpty) return;
                    final name = await _promptText(
                      context,
                      ui(context, "新建文件夹名称"),
                    );
                    if (name != null && name.isNotEmpty) {
                      await repo.createFolder(
                        vaultId:
                            session.activeVaultId ?? session.vaults.first.id,
                        name: name,
                      );
                      ref.read(vaultSessionProvider.notifier).refreshAll();
                    }
                  },
                  icon: const Icon(Icons.create_new_folder_outlined),
                  label: Text(ui(context, "新建分类")),
                ),
                const SizedBox(height: 12),
                for (final f in session.folders)
                  ListTile(
                    leading: const Icon(Icons.folder_outlined),
                    title: Text(f.name),
                    trailing: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        IconButton(
                          icon: const Icon(Icons.edit_outlined),
                          onPressed: () async {
                            final name = await _promptText(
                              context,
                              ui(context, "重命名文件夹"),
                              initial: f.name,
                            );
                            if (name != null && name.isNotEmpty) {
                              await repo.renameFolder(f.id, name);
                              ref
                                  .read(vaultSessionProvider.notifier)
                                  .refreshAll();
                            }
                          },
                        ),
                        IconButton(
                          icon: const Icon(Icons.delete_outline_rounded),
                          onPressed: () async {
                            await repo.deleteFolder(f.id);
                            ref
                                .read(vaultSessionProvider.notifier)
                                .refreshAll();
                          },
                        ),
                      ],
                    ),
                  ),
              ],
            ),
            // 3. 标签
            ListView(
              padding: const EdgeInsets.all(16),
              children: tagCounts.isEmpty
                  ? [
                      Center(
                        child: Padding(
                          padding: EdgeInsets.all(32),
                          child: Text(ui(context, "暂无标签，可在编辑条目时添加标签")),
                        ),
                      ),
                    ]
                  : tagCounts.entries
                        .map(
                          (e) => ListTile(
                            leading: const Icon(Icons.label_outline_rounded),
                            title: Text(e.key),
                            subtitle: Text(ui(context, "{0} 个条目", [e.value])),
                            trailing: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                IconButton(
                                  icon: const Icon(Icons.edit_outlined),
                                  onPressed: () async {
                                    final name = await _promptText(
                                      context,
                                      ui(context, "重命名标签"),
                                      initial: e.key,
                                    );
                                    if (name != null && name.isNotEmpty) {
                                      await repo.renameTag(e.key, name);
                                      ref
                                          .read(vaultSessionProvider.notifier)
                                          .refreshAll();
                                    }
                                  },
                                ),
                                IconButton(
                                  icon: const Icon(
                                    Icons.delete_outline_rounded,
                                  ),
                                  onPressed: () async {
                                    await repo.deleteTag(e.key);
                                    ref
                                        .read(vaultSessionProvider.notifier)
                                        .refreshAll();
                                  },
                                ),
                              ],
                            ),
                          ),
                        )
                        .toList(),
            ),
          ],
        ),
      ),
    );
  }
}
