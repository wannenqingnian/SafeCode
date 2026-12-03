import 'dart:async';

import 'package:flutter/foundation.dart' show ValueListenable;
import 'package:flutter/material.dart';

import '../../core/l10n/app_strings.dart';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:scrollable_positioned_list/scrollable_positioned_list.dart';

import '../../core/security/android_security_service.dart';
import '../../core/state/vault_providers.dart';
import '../../core/sync/sync_client.dart';
import '../../core/vault/card_templates.dart';
import '../../core/vault/vault_models.dart';
import '../browser/in_app_browser_screen.dart';
import '../sync/sync_devices_screen.dart';
import 'item_detail_screen.dart';
import 'item_editor_screen.dart';
import 'vault_manage_screen.dart';

enum _VaultViewFilter {
  all('全部项目'),
  favorites('收藏'),
  history('历史记录'),
  passkeys('通行密钥'),
  passwords('密码'),
  cards('信用卡'),
  notes('笔记'),
  images('图片'),
  files('文件'),
  weakPasswords('弱密码'),
  reusedPasswords('密码相同'),
  expiringSoon('即将到期'),
  expired('已过期'),
  archived('已归档'),
  trash('回收站'),
  folder('分类'),
  tag('标签');

  const _VaultViewFilter(this.title);
  final String title;
}

final _activeVaultItemsProvider = Provider.autoDispose((ref) {
  final items = ref.watch(vaultSessionProvider.select((s) => s.items));
  return items.where((i) => !i.isDeleted && !i.payload.isArchived).toList();
});

final _vaultListAuditProvider = Provider.autoDispose((ref) {
  final items = ref.watch(_activeVaultItemsProvider);
  return ref.watch(securityCenterProvider).analyzeLocal(items);
});

bool _isImageAttachmentMeta(AttachmentMeta a) {
  final mime = a.mimeType.toLowerCase();
  final name = a.fileName.toLowerCase();
  return mime.startsWith('image/') ||
      name.endsWith('.png') ||
      name.endsWith('.jpg') ||
      name.endsWith('.jpeg') ||
      name.endsWith('.webp');
}

class _VaultSidebarStats {
  const _VaultSidebarStats({
    required this.weakIds,
    required this.reusedIds,
    required this.expiredIds,
    required this.expiringSoonIds,
    required this.activeById,
    required this.favCount,
    required this.pwdCount,
    required this.cardCount,
    required this.noteCount,
    required this.imgCount,
    required this.fileCount,
    required this.archivedCount,
    required this.trashCount,
    required this.tagCounts,
    required this.sortedTags,
  });

  final Set<String> weakIds;
  final Set<String> reusedIds;
  final Set<String> expiredIds;
  final Set<String> expiringSoonIds;
  final Map<String, VaultItem> activeById;
  final int favCount;
  final int pwdCount;
  final int cardCount;
  final int noteCount;
  final int imgCount;
  final int fileCount;
  final int archivedCount;
  final int trashCount;
  final Map<String, int> tagCounts;
  final List<String> sortedTags;

  int get expiringCount => expiringSoonIds.length;
  int get expiredCount => expiredIds.length;
}

final _vaultSidebarStatsProvider = Provider.autoDispose<_VaultSidebarStats>((
  ref,
) {
  final allItems = ref.watch(vaultSessionProvider.select((s) => s.items));
  final active = ref.watch(_activeVaultItemsProvider);
  final auditReport = ref.watch(_vaultListAuditProvider);
  final expiryWarningDays = ref.watch(
    appThemeProvider.select((t) => t.expiryWarningDays),
  );

  final weakIds = {for (final item in auditReport.weakItems) item.id};
  final reusedIds = {
    for (final group in auditReport.reusedGroups)
      for (final item in group) item.id,
  };

  final now = DateTime.now();
  final warnLimit = now.add(Duration(days: expiryWarningDays));
  final expiredIds = <String>{};
  final expiringSoonIds = <String>{};
  final activeById = <String, VaultItem>{};
  final tagCounts = <String, int>{};

  var favCount = 0;
  var pwdCount = 0;
  var cardCount = 0;
  var noteCount = 0;
  var imgCount = 0;
  var fileCount = 0;

  for (final item in active) {
    activeById[item.id] = item;
    if (item.isFavorite) favCount++;
    if (item.type == VaultItemType.websiteLogin ||
        item.payload.password.isNotEmpty) {
      pwdCount++;
    }
    if (item.type == VaultItemType.bankCard) cardCount++;
    if (item.type == VaultItemType.secureNote) noteCount++;

    var hasImage = false;
    var hasFile = false;
    for (final a in item.payload.attachments) {
      if (_isImageAttachmentMeta(a)) {
        hasImage = true;
      } else {
        hasFile = true;
      }
      if (hasImage && hasFile) break;
    }
    if (hasImage) imgCount++;
    if (hasFile) fileCount++;

    final expiry = item.payload.parsedExpiryDate();
    if (expiry != null) {
      if (expiry.isBefore(now)) {
        expiredIds.add(item.id);
      } else if (!expiry.isAfter(warnLimit)) {
        expiringSoonIds.add(item.id);
      }
    }

    for (final tag in item.payload.tags) {
      tagCounts[tag] = (tagCounts[tag] ?? 0) + 1;
    }
  }

  var archivedCount = 0;
  var trashCount = 0;
  for (final item in allItems) {
    if (item.isDeleted) {
      trashCount++;
    } else if (item.payload.isArchived) {
      archivedCount++;
    }
  }

  final sortedTags = tagCounts.keys.toList()..sort();
  return _VaultSidebarStats(
    weakIds: weakIds,
    reusedIds: reusedIds,
    expiredIds: expiredIds,
    expiringSoonIds: expiringSoonIds,
    activeById: activeById,
    favCount: favCount,
    pwdCount: pwdCount,
    cardCount: cardCount,
    noteCount: noteCount,
    imgCount: imgCount,
    fileCount: fileCount,
    archivedCount: archivedCount,
    trashCount: trashCount,
    tagCounts: tagCounts,
    sortedTags: sortedTags,
  );
});

class VaultListScreen extends ConsumerStatefulWidget {
  const VaultListScreen({super.key, this.topRequest});

  final ValueListenable<int>? topRequest;

  @override
  ConsumerState<VaultListScreen> createState() => _VaultListScreenState();
}

class _VaultListScreenState extends ConsumerState<VaultListScreen> {
  final _searchController = TextEditingController();
  Timer? _searchDebounce;
  String _searchQuery = '';
  List<VaultItem>? _lastPrefetchedItems;
  final _itemScroll = ItemScrollController();
  final _listColumnKey = GlobalKey();
  _VaultViewFilter _viewFilter = _VaultViewFilter.all;
  String? _selectedTag;
  String? _selectedFolderId;
  String? _desktopSelectedItemId;
  String? _revealedItemId;
  bool _speedDialOpen = false;
  bool _syncing = false;

  @override
  void initState() {
    super.initState();
    widget.topRequest?.addListener(_scrollToTop);
    _prefetchItemAppIcons(ref.read(vaultSessionProvider).items);
  }

  @override
  void didUpdateWidget(covariant VaultListScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.topRequest != widget.topRequest) {
      oldWidget.topRequest?.removeListener(_scrollToTop);
      widget.topRequest?.addListener(_scrollToTop);
    }
  }

  void _scrollToTop() {
    if (_itemScroll.isAttached) _itemScroll.jumpTo(index: 0);
  }

  void _prefetchItemAppIcons(List<VaultItem> items) {
    if (identical(_lastPrefetchedItems, items)) return;
    _lastPrefetchedItems = items;
    final pkgs = <String>[];
    for (final item in items) {
      for (final cf in item.payload.customFields) {
        if (cf.fieldType == 'app' && cf.value.trim().isNotEmpty) {
          pkgs.add(cf.value);
        }
      }
    }
    if (pkgs.isEmpty) return;
    ref.read(androidSecurityProvider).prefetchIconsForPackages(pkgs).then((ok) {
      if (ok && mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    _searchDebounce?.cancel();
    widget.topRequest?.removeListener(_scrollToTop);
    _searchController.dispose();
    super.dispose();
  }

  InstalledAppInfo? _resolveItemApp(VaultItem item) {
    final security = ref.read(androidSecurityProvider);
    for (final cf in item.payload.customFields) {
      if (cf.fieldType == 'app' && cf.value.trim().isNotEmpty) {
        final matched = security.findCachedApp(cf.value);
        if (matched != null) return matched;
      }
    }
    return null;
  }

  bool _isImageAttachment(AttachmentMeta a) => _isImageAttachmentMeta(a);

  Future<void> _openTemplatePickerDialog() async {
    setState(() => _speedDialOpen = false);
    final repo = ref.read(vaultRepositoryProvider);
    var recentIds = await repo.getRecentTemplateIds();
    if (!mounted) return;

    final chosen = await showDialog<CardTemplate>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlgState) {
          final recentSet = recentIds.toSet();
          final ordered = <CardTemplate>[
            for (final id in recentIds)
              ...CardTemplate.builtins.where((t) => t.id == id),
            ...CardTemplate.builtins.where((t) => !recentSet.contains(t.id)),
          ];

          return AlertDialog(
            title: Text(ui(ctx, "选择模板")),
            contentPadding: const EdgeInsets.fromLTRB(0, 12, 0, 0),
            content: SizedBox(
              width: 340,
              height: 440,
              child: ListView.builder(
                itemCount: ordered.length,
                itemBuilder: (context, index) {
                  final tpl = ordered[index];
                  final isRecent = recentSet.contains(tpl.id);
                  return ListTile(
                    leading: CircleAvatar(
                      radius: 18,
                      backgroundColor: Theme.of(ctx)
                          .colorScheme
                          .surfaceContainerHighest,
                      child: Icon(
                        tpl.icon,
                        size: 20,
                        color: Theme.of(ctx).colorScheme.onSurfaceVariant,
                      ),
                    ),
                    title: Text(
                      ui(ctx, tpl.name),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                    trailing: isRecent
                        ? Icon(
                            Icons.access_time_rounded,
                            size: 18,
                            color: Theme.of(ctx).colorScheme.outline,
                          )
                        : null,
                    onTap: () => Navigator.of(ctx).pop(tpl),
                  );
                },
              ),
            ),
            actionsAlignment: MainAxisAlignment.spaceBetween,
            actions: [
              TextButton(
                onPressed: () async {
                  await repo.resetRecentTemplates();
                  recentIds = const [];
                  setDlgState(() {});
                },
                child: Text(ui(ctx, "还原")),
              ),
              TextButton(
                onPressed: () => Navigator.of(ctx).pop(),
                child: Text(ui(ctx, "取消")),
              ),
            ],
          );
        },
      ),
    );

    if (chosen != null && mounted) {
      await repo.recordRecentTemplate(chosen.id);
      if (!mounted) return;
      Navigator.of(context)
          .push(ItemEditorScreen.route(context, template: chosen));
    }
  }

  void _openQuickNote() {
    setState(() => _speedDialOpen = false);
    Navigator.of(context).push(
      ItemEditorScreen.route(context, template: CardTemplate.noteTemplate),
    );
  }

  Future<void> _triggerQuickSync() async {
    final cfg = ref.read(appThemeProvider).syncConfig;
    if (cfg.provider == CloudSyncProvider.none || !cfg.isConfigured) {
      Navigator.of(context).push(
        SyncDevicesScreen.route(context),
      );
      return;
    }
    setState(() => _syncing = true);
    try {
      final report = await ref.read(cloudSyncEngineProvider).syncNow(cfg);
      await ref.read(appThemeProvider.notifier).recordSyncResult(cfg, report);
      ref.read(vaultSessionProvider.notifier).refreshAll();
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              ui(context, "同步完成 (Rev {0}) · {1} · 拉取 {2} · 上传 {3}", [
                report.newVaultRevision,
                SyncConfig.formatSyncTime(report.syncedAt),
                report.pulledNew + report.pulledUpdated,
                report.pushedCount,
              ]),
            ),
          ),
        );
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text(ui(context, "同步失败：{0}", [e]))));
      }
    } finally {
      if (mounted) setState(() => _syncing = false);
    }
  }

  Future<void> _showSortDialog() async {
    final current = ref.read(appThemeProvider).sortMode;
    final picked = await showDialog<VaultSortMode>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: Text(ui(ctx, "排序方式")),
        children: [
          for (final mode in VaultSortMode.values)
            ListTile(
              leading: Icon(
                current == mode
                    ? Icons.radio_button_checked_rounded
                    : Icons.radio_button_off_rounded,
              ),
              title: Text(ui(ctx, mode.label)),
              onTap: () => Navigator.of(ctx).pop(mode),
            ),
        ],
      ),
    );
    if (picked != null) {
      ref.read(appThemeProvider.notifier).setSortMode(picked);
    }
  }

  Future<bool> _confirmPermanentDelete(VaultItem item) async {
    final title = item.payload.title.isEmpty
        ? ui(context, "未命名条目")
        : item.payload.title;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(ui(ctx, "永久删除条目")),
        content: Text(ui(ctx, "确定要永久删除「{0}」吗？此操作无法撤销。", [title])),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: Text(ui(ctx, "取消")),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(ctx).colorScheme.error,
              foregroundColor: Theme.of(ctx).colorScheme.onError,
            ),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: Text(ui(ctx, "永久删除")),
          ),
        ],
      ),
    );
    return confirmed ?? false;
  }

  Future<void> _handleRevealDeleteTap(VaultItem item, bool isTrash) async {
    if (_revealedItemId == item.id) {
      setState(() => _revealedItemId = null);
    }
    if (isTrash) {
      final confirmed = await _confirmPermanentDelete(item);
      if (!confirmed || !mounted) return;
    }
    await _handleSwipeDismiss(item, isTrash);
  }

  Future<void> _handleSwipeDismiss(VaultItem item, bool isTrash) async {
    if (_desktopSelectedItemId == item.id) {
      setState(() => _desktopSelectedItemId = null);
    }
    final notifier = ref.read(vaultSessionProvider.notifier);
    final title = item.payload.title.isEmpty
        ? ui(context, "未命名条目")
        : item.payload.title;
    if (isTrash) {
      await notifier.permanentlyDelete(item.id);
      if (mounted) {
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(content: Text(ui(context, "已永久删除「{0}」", [title]))),
        );
      }
      return;
    }

    await notifier.softDelete(item.id);
    if (mounted) {
      final messenger = ScaffoldMessenger.of(context);
      messenger.hideCurrentSnackBar();
      messenger.showSnackBar(
        SnackBar(
          content: Text(ui(context, "已将「{0}」移入回收站", [title])),
          action: SnackBarAction(
            label: ui(context, "撤销"),
            onPressed: () {
              notifier.restore(item.id);
            },
          ),
        ),
      );
    }
  }

  Future<void> _showGlobalPasswordHistory() async {
    final items = ref
        .read(vaultSessionProvider)
        .items
        .where((i) => !i.isDeleted && i.payload.passwordHistory.isNotEmpty)
        .toList();
    final entries = <({String title, String password, DateTime at})>[];
    for (final item in items) {
      for (final h in item.payload.passwordHistory) {
        entries.add((
          title: item.payload.title.isEmpty
              ? ui(context, "未命名条目")
              : item.payload.title,
          password: h.password,
          at: h.changedAt,
        ));
      }
    }
    entries.sort((a, b) => b.at.compareTo(a.at));

    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      showDragHandle: true,
      builder: (ctx) => SafeArea(
        child: SizedBox(
          height: 440,
          child: Column(
            children: [
              ListTile(
                title: Text(
                  ui(ctx, "全局密码历史记录 ({0})", [entries.length]),
                  style: const TextStyle(fontWeight: FontWeight.bold),
                ),
              ),
              Expanded(
                child: entries.isEmpty
                    ? Center(child: Text(ui(ctx, "暂无密码历史记录")))
                    : ListView.builder(
                        itemCount: entries.length,
                        itemBuilder: (_, i) {
                          final e = entries[i];
                          return ListTile(
                            dense: true,
                            title: Text(e.title),
                            subtitle: Text(
                              '${e.at.toLocal().toString().substring(0, 19)} · ••••••••',
                            ),
                            trailing: TextButton(
                              onPressed: () async {
                                await ref
                                    .read(androidSecurityProvider)
                                    .copySensitive(e.password);
                                if (ctx.mounted) {
                                  ScaffoldMessenger.of(ctx).showSnackBar(
                                    SnackBar(
                                      content: Text(
                                        ui(ctx, "历史密码已复制，30 秒后自动清除"),
                                      ),
                                    ),
                                  );
                                }
                              },
                              child: Text(ui(ctx, "复制")),
                            ),
                          );
                        },
                      ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final session = ref.watch(vaultSessionProvider);
    final themeState = ref.watch(appThemeProvider);
    final theme = Theme.of(context);

    final allItems = session.items;
    _prefetchItemAppIcons(allItems);
    final active = ref.watch(_activeVaultItemsProvider);
    final stats = ref.watch(_vaultSidebarStatsProvider);
    final weakIds = stats.weakIds;
    final reusedIds = stats.reusedIds;

    // 侧边栏统计数量（由 _vaultSidebarStatsProvider 缓存，避免交互/搜索时重复全量扫描）
    final favCount = stats.favCount;
    final historyItems = session.recentlyViewedIds
        .map((id) => stats.activeById[id])
        .whereType<VaultItem>()
        .toList();
    final pwdCount = stats.pwdCount;
    final cardCount = stats.cardCount;
    final noteCount = stats.noteCount;
    final imgCount = stats.imgCount;
    final fileCount = stats.fileCount;
    final expiringCount = stats.expiringCount;
    final expiredCount = stats.expiredCount;
    final archivedCount = stats.archivedCount;
    final trashCount = stats.trashCount;
    final tagCounts = stats.tagCounts;
    final sortedTags = stats.sortedTags;

    // 根据当前视图过滤
    List<VaultItem> filtered = switch (_viewFilter) {
      _VaultViewFilter.all => List<VaultItem>.from(active),
      _VaultViewFilter.favorites => active.where((i) => i.isFavorite).toList(),
      _VaultViewFilter.history => List<VaultItem>.from(historyItems),
      _VaultViewFilter.passkeys =>
        active.where((i) => i.payload.passkeys.isNotEmpty).toList(),
      _VaultViewFilter.passwords =>
        active
            .where(
              (i) =>
                  i.type == VaultItemType.websiteLogin ||
                  i.payload.password.isNotEmpty,
            )
            .toList(),
      _VaultViewFilter.cards =>
        active.where((i) => i.type == VaultItemType.bankCard).toList(),
      _VaultViewFilter.notes =>
        active.where((i) => i.type == VaultItemType.secureNote).toList(),
      _VaultViewFilter.images =>
        active
            .where((i) => i.payload.attachments.any(_isImageAttachment))
            .toList(),
      _VaultViewFilter.files =>
        active
            .where(
              (i) => i.payload.attachments.any((a) => !_isImageAttachment(a)),
            )
            .toList(),
      _VaultViewFilter.weakPasswords =>
        active.where((i) => weakIds.contains(i.id)).toList(),
      _VaultViewFilter.reusedPasswords =>
        active.where((i) => reusedIds.contains(i.id)).toList(),
      _VaultViewFilter.expiringSoon =>
        active.where((i) => stats.expiringSoonIds.contains(i.id)).toList(),
      _VaultViewFilter.expired =>
        active.where((i) => stats.expiredIds.contains(i.id)).toList(),
      _VaultViewFilter.archived =>
        allItems.where((i) => !i.isDeleted && i.payload.isArchived).toList(),
      _VaultViewFilter.trash => allItems.where((i) => i.isDeleted).toList(),
      _VaultViewFilter.folder =>
        active
            .where(
              (i) =>
                  _selectedFolderId != null && i.folderId == _selectedFolderId,
            )
            .toList(),
      _VaultViewFilter.tag =>
        active
            .where(
              (i) =>
                  _selectedTag != null && i.payload.tags.contains(_selectedTag),
            )
            .toList(),
    };

    // 搜索过滤（支持按偏好开关决定是否搜索密码内容）
    final q = _searchQuery;
    if (q.isNotEmpty) {
      filtered = filtered.where((item) {
        final p = item.payload;
        if (p.title.toLowerCase().contains(q) ||
            p.username.toLowerCase().contains(q) ||
            p.email.toLowerCase().contains(q) ||
            p.notes.toLowerCase().contains(q) ||
            p.urls.any((u) => u.toLowerCase().contains(q)) ||
            (p.passkeys.isNotEmpty &&
                ('通行密钥'.contains(q) ||
                    p.passkeys.any(
                      (key) => key.rpId.toLowerCase().contains(q),
                    ))) ||
            p.tags.any((t) => t.toLowerCase().contains(q)) ||
            p.customFields.any(
              (cf) =>
                  cf.label.toLowerCase().contains(q) ||
                  cf.value.toLowerCase().contains(q),
            )) {
          return true;
        }
        if (themeState.searchByPassword &&
            p.password.toLowerCase().contains(q)) {
          return true;
        }
        return false;
      }).toList();
    }

    // 排序（历史记录保持最近查看顺序；其他视图应用收藏置顶 + 所选排序模式）
    if (_viewFilter != _VaultViewFilter.history) {
      filtered.sort((a, b) {
        if (themeState.favoritesOnTop && a.isFavorite != b.isFavorite) {
          return a.isFavorite ? -1 : 1;
        }
        return switch (themeState.sortMode) {
          VaultSortMode.nameAsc => a.payload.title.toLowerCase().compareTo(
            b.payload.title.toLowerCase(),
          ),
          VaultSortMode.updatedDesc => b.updatedAt.compareTo(a.updatedAt),
          VaultSortMode.createdDesc => b.createdAt.compareTo(a.createdAt),
        };
      });
    }

    final isTrash = _viewFilter == _VaultViewFilter.trash;
    final selectedFolderName = session.folders
        .where((f) => f.id == _selectedFolderId)
        .firstOrNull
        ?.name;
    final appBarTitle = switch (_viewFilter) {
      _VaultViewFilter.tag => '# ${_selectedTag ?? ''}',
      _VaultViewFilter.folder => selectedFolderName ?? ui(context, "分类"),
      _ => ui(context, _viewFilter.title),
    };

    final screenWidth = MediaQuery.of(context).size.width;
    final isWideSplit = screenWidth >= 900;
    final isThreePaneDesktop = screenWidth >= 1120;
    final panels = themeState.collapsedVaultPanels;
    final categorySidebarCollapsed = panels.contains('categories');
    final detailSidebarCollapsed = panels.contains('details');
    bool sectionCollapsed(String title) => panels.contains('section:$title');
    void togglePanel(String id) =>
        ref.read(appThemeProvider.notifier).toggleVaultPanel(id);
    final letterIndexes = <String, int>{};
    for (var i = 0; i < filtered.length; i++) {
      final title = filtered[i].payload.title.trimLeft().toUpperCase();
      final first = title.isEmpty ? 0 : title.codeUnitAt(0);
      final letter = first >= 65 && first <= 90
          ? String.fromCharCode(first)
          : '#';
      letterIndexes.putIfAbsent(letter, () => i);
    }

    void selectFilter(
      _VaultViewFilter f, {
      String? tag,
      String? folderId,
      bool closeDrawer = true,
    }) {
      setState(() {
        _viewFilter = f;
        _selectedTag = tag;
        _selectedFolderId = folderId;
        _speedDialOpen = false;
      });
      if (closeDrawer && !isThreePaneDesktop) {
        Navigator.of(context).pop();
      }
    }

    Widget sectionHeader(String title, {Color? color, VoidCallback? onEdit}) {
      final collapsed = sectionCollapsed(title);
      return _DrawerSectionHeader(
        ui(context, title),
        color: color,
        onEdit: onEdit,
        collapsed: collapsed,
        onToggle: () => togglePanel('section:$title'),
      );
    }

    Widget buildCategorySidebar({required bool isDrawer}) {
      return ListView(
        padding: EdgeInsets.zero,
        children: [
          SafeArea(
            bottom: false,
            child: Padding(
              padding: const EdgeInsets.fromLTRB(12, 12, 12, 8),
              child: Card(
                child: InkWell(
                  borderRadius: BorderRadius.circular(20),
                  onTap: () {
                    if (isDrawer) Navigator.of(context).pop();
                    Navigator.of(context).push(
                      SyncDevicesScreen.route(context),
                    );
                  },
                  child: Padding(
                    padding: const EdgeInsets.all(12),
                    child: Row(
                      children: [
                        Container(
                          width: 36,
                          height: 36,
                          decoration: BoxDecoration(
                            color: theme.colorScheme.primaryContainer,
                            borderRadius: BorderRadius.circular(11),
                          ),
                          child: Icon(
                            Icons.cloud_done_outlined,
                            color: theme.colorScheme.primary,
                            size: 20,
                          ),
                        ),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                ui(context, "云同步"),
                                style: theme.textTheme.labelLarge?.copyWith(
                                  fontWeight: FontWeight.w700,
                                ),
                              ),
                              Text(
                                ui(
                                  context,
                                  themeState.syncConfig.providerLabel,
                                ),
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: theme.textTheme.bodySmall?.copyWith(
                                  color: theme.colorScheme.onSurfaceVariant,
                                ),
                              ),
                              if (themeState.syncConfig.formattedLastSyncAt !=
                                  null)
                                Text(
                                  ui(context, "最近：{0}", [
                                    themeState.syncConfig.formattedLastSyncAt,
                                  ]),
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: theme.textTheme.labelSmall?.copyWith(
                                    color: theme.colorScheme.onSurfaceVariant,
                                  ),
                                ),
                            ],
                          ),
                        ),
                        Icon(
                          Icons.chevron_right_rounded,
                          size: 18,
                          color: theme.colorScheme.onSurfaceVariant,
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            ),
          ),
          sectionHeader('常用'),
          if (!sectionCollapsed('常用')) ...[
            _DrawerItem(
              icon: Icons.grid_view_rounded,
              label: ui(context, "全部项目"),
              count: active.length,
              selected: _viewFilter == _VaultViewFilter.all,
              onTap: () =>
                  selectFilter(_VaultViewFilter.all, closeDrawer: isDrawer),
            ),
            _DrawerItem(
              icon: Icons.star_rounded,
              iconColor: Colors.amber.shade700,
              label: ui(context, "收藏"),
              count: favCount,
              selected: _viewFilter == _VaultViewFilter.favorites,
              onTap: () => selectFilter(
                _VaultViewFilter.favorites,
                closeDrawer: isDrawer,
              ),
            ),
            _DrawerItem(
              icon: Icons.history_rounded,
              label: ui(context, "历史记录"),
              count: historyItems.length,
              selected: _viewFilter == _VaultViewFilter.history,
              onTap: () =>
                  selectFilter(_VaultViewFilter.history, closeDrawer: isDrawer),
            ),
            _DrawerItem(
              icon: Icons.vpn_key_outlined,
              label: ui(context, "通行密钥"),
              count: active
                  .where((item) => item.payload.passkeys.isNotEmpty)
                  .length,
              selected: _viewFilter == _VaultViewFilter.passkeys,
              onTap: () => selectFilter(
                _VaultViewFilter.passkeys,
                closeDrawer: isDrawer,
              ),
            ),
          ],
          const Divider(height: 16),
          sectionHeader(
            '分类',
            onEdit: () {
              if (isDrawer) Navigator.of(context).pop();
              Navigator.of(context).push(
                MaterialPageRoute<void>(
                  builder: (_) => const VaultManageScreen(initialTabIndex: 1),
                ),
              );
            },
          ),
          if (!sectionCollapsed('分类')) ...[
            for (final folder in session.folders)
              _DrawerItem(
                icon: Icons.folder_outlined,
                label: folder.name,
                count: active.where((i) => i.folderId == folder.id).length,
                selected:
                    _viewFilter == _VaultViewFilter.folder &&
                    _selectedFolderId == folder.id,
                onTap: () => selectFilter(
                  _VaultViewFilter.folder,
                  folderId: folder.id,
                  closeDrawer: isDrawer,
                ),
              ),
            _DrawerItem(
              icon: Icons.key_rounded,
              label: ui(context, "密码"),
              count: pwdCount,
              selected: _viewFilter == _VaultViewFilter.passwords,
              onTap: () => selectFilter(
                _VaultViewFilter.passwords,
                closeDrawer: isDrawer,
              ),
            ),
            _DrawerItem(
              icon: Icons.credit_card_rounded,
              label: ui(context, "信用卡"),
              count: cardCount,
              selected: _viewFilter == _VaultViewFilter.cards,
              onTap: () =>
                  selectFilter(_VaultViewFilter.cards, closeDrawer: isDrawer),
            ),
            _DrawerItem(
              icon: Icons.note_alt_outlined,
              label: ui(context, "笔记"),
              count: noteCount,
              selected: _viewFilter == _VaultViewFilter.notes,
              onTap: () =>
                  selectFilter(_VaultViewFilter.notes, closeDrawer: isDrawer),
            ),
            _DrawerItem(
              icon: Icons.image_outlined,
              label: ui(context, "图片"),
              count: imgCount,
              selected: _viewFilter == _VaultViewFilter.images,
              onTap: () =>
                  selectFilter(_VaultViewFilter.images, closeDrawer: isDrawer),
            ),
            _DrawerItem(
              icon: Icons.attach_file_rounded,
              label: ui(context, "文件"),
              count: fileCount,
              selected: _viewFilter == _VaultViewFilter.files,
              onTap: () =>
                  selectFilter(_VaultViewFilter.files, closeDrawer: isDrawer),
            ),
            _DrawerItem(
              icon: Icons.dashboard_customize_outlined,
              label: ui(context, "模板"),
              count: CardTemplate.builtins.length,
              selected: false,
              onTap: () {
                if (isDrawer) Navigator.of(context).pop();
                _openTemplatePickerDialog();
              },
            ),
          ],
          if (sortedTags.isNotEmpty) ...[
            const Divider(height: 16),
            sectionHeader(
              '标签',
              onEdit: () {
                if (isDrawer) Navigator.of(context).pop();
                Navigator.of(context).push(
                  MaterialPageRoute<void>(
                    builder: (_) => const VaultManageScreen(initialTabIndex: 2),
                  ),
                );
              },
            ),
            if (!sectionCollapsed('标签'))
              for (final tag in sortedTags)
                _DrawerItem(
                  icon: Icons.label_outline_rounded,
                  label: tag,
                  count: tagCounts[tag] ?? 0,
                  selected:
                      _viewFilter == _VaultViewFilter.tag &&
                      _selectedTag == tag,
                  onTap: () => selectFilter(
                    _VaultViewFilter.tag,
                    tag: tag,
                    closeDrawer: isDrawer,
                  ),
                ),
          ],
          const Divider(height: 16),
          sectionHeader('安全管理', color: theme.colorScheme.error),
          if (!sectionCollapsed('安全管理')) ...[
            _DrawerItem(
              icon: Icons.lock_open_rounded,
              iconColor: weakIds.isNotEmpty ? theme.colorScheme.error : null,
              label: ui(context, "弱密码"),
              count: weakIds.length,
              selected: _viewFilter == _VaultViewFilter.weakPasswords,
              onTap: () => selectFilter(
                _VaultViewFilter.weakPasswords,
                closeDrawer: isDrawer,
              ),
            ),
            _DrawerItem(
              icon: Icons.warning_amber_rounded,
              iconColor: reusedIds.isNotEmpty ? theme.colorScheme.error : null,
              label: ui(context, "密码相同"),
              count: reusedIds.length,
              selected: _viewFilter == _VaultViewFilter.reusedPasswords,
              onTap: () => selectFilter(
                _VaultViewFilter.reusedPasswords,
                closeDrawer: isDrawer,
              ),
            ),
          ],
          const Divider(height: 16),
          sectionHeader('特殊'),
          if (!sectionCollapsed('特殊')) ...[
            _DrawerItem(
              icon: Icons.hourglass_bottom_rounded,
              label: ui(context, "即将到期"),
              count: expiringCount,
              selected: _viewFilter == _VaultViewFilter.expiringSoon,
              onTap: () => selectFilter(
                _VaultViewFilter.expiringSoon,
                closeDrawer: isDrawer,
              ),
            ),
            _DrawerItem(
              icon: Icons.event_busy_rounded,
              label: ui(context, "已过期"),
              count: expiredCount,
              selected: _viewFilter == _VaultViewFilter.expired,
              onTap: () =>
                  selectFilter(_VaultViewFilter.expired, closeDrawer: isDrawer),
            ),
            _DrawerItem(
              icon: Icons.archive_outlined,
              label: ui(context, "已归档"),
              count: archivedCount,
              selected: _viewFilter == _VaultViewFilter.archived,
              onTap: () => selectFilter(
                _VaultViewFilter.archived,
                closeDrawer: isDrawer,
              ),
            ),
            _DrawerItem(
              icon: Icons.delete_outline_rounded,
              label: ui(context, "回收站"),
              count: trashCount,
              selected: _viewFilter == _VaultViewFilter.trash,
              onTap: () =>
                  selectFilter(_VaultViewFilter.trash, closeDrawer: isDrawer),
            ),
            const SizedBox(height: 24),
          ],
        ],
      );
    }

    return Scaffold(
      appBar: isThreePaneDesktop
          ? null
          : AppBar(
              title: Text(appBarTitle),
              actions: [
                if (isWideSplit)
                  IconButton(
                    tooltip: detailSidebarCollapsed
                        ? ui(context, "展开详情侧栏")
                        : ui(context, "折叠详情侧栏"),
                    icon: const Icon(Icons.view_sidebar_outlined),
                    onPressed: () => togglePanel('details'),
                  ),
                if (_syncing)
                  const Padding(
                    padding: EdgeInsets.symmetric(horizontal: 12),
                    child: SizedBox(
                      width: 18,
                      height: 18,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    ),
                  ),
                PopupMenuButton<String>(
                  onSelected: (value) {
                    switch (value) {
                      case 'sync':
                        _triggerQuickSync();
                      case 'browser':
                        Navigator.of(context).push(
                          MaterialPageRoute<void>(
                            builder: (_) => const InAppBrowserScreen(
                              initialUrl: 'https://www.bing.com',
                            ),
                          ),
                        );
                      case 'sort':
                        _showSortDialog();
                      case 'tags':
                        Navigator.of(context).push(
                          MaterialPageRoute<void>(
                            builder: (_) =>
                                const VaultManageScreen(initialTabIndex: 1),
                          ),
                        );
                      case 'history':
                        _showGlobalPasswordHistory();
                      case 'lock':
                        WidgetsBinding.instance.addPostFrameCallback((_) {
                          if (mounted) {
                            ref.read(vaultSessionProvider.notifier).lock();
                          }
                        });
                    }
                  },
                  itemBuilder: (_) => [
                    PopupMenuItem(
                      value: 'sync',
                      child: ListTile(
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        leading: const Icon(
                          Icons.cloud_sync_outlined,
                          size: 20,
                        ),
                        title: Text(ui(context, "同步")),
                        subtitle:
                            themeState.syncConfig.formattedLastSyncAt != null
                            ? Text(
                                ui(context, "最近：{0}", [
                                  themeState.syncConfig.formattedLastSyncAt,
                                ]),
                                style: theme.textTheme.labelSmall,
                              )
                            : null,
                      ),
                    ),
                    PopupMenuItem(
                      value: 'browser',
                      child: ListTile(
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        leading: Icon(Icons.public_rounded, size: 20),
                        title: Text(ui(context, "内置浏览器")),
                      ),
                    ),
                    PopupMenuItem(
                      value: 'sort',
                      child: ListTile(
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        leading: Icon(Icons.sort_rounded, size: 20),
                        title: Text(ui(context, "排序")),
                      ),
                    ),
                    PopupMenuItem(
                      value: 'tags',
                      child: ListTile(
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        leading: Icon(Icons.folder_outlined, size: 20),
                        title: Text(ui(context, "管理分类与标签")),
                      ),
                    ),
                    PopupMenuItem(
                      value: 'history',
                      child: ListTile(
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        leading: Icon(Icons.history_rounded, size: 20),
                        title: Text(ui(context, "密码历史记录")),
                      ),
                    ),
                    PopupMenuItem(
                      value: 'lock',
                      child: ListTile(
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        leading: Icon(Icons.lock_rounded, size: 20),
                        title: Text(ui(context, "锁定")),
                      ),
                    ),
                  ],
                ),
              ],
            ),
      drawer: isThreePaneDesktop
          ? null
          : Drawer(child: buildCategorySidebar(isDrawer: true)),
      body: Builder(
        builder: (context) {
          final listColumn = Column(
            children: [
              if (isThreePaneDesktop)
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 14, 12, 6),
                  child: Row(
                    children: [
                      IconButton(
                        tooltip: categorySidebarCollapsed
                            ? ui(context, "展开分类侧栏")
                            : ui(context, "折叠分类侧栏"),
                        visualDensity: VisualDensity.compact,
                        icon: Icon(
                          categorySidebarCollapsed
                              ? Icons.menu_open_rounded
                              : Icons.menu_rounded,
                          size: 20,
                        ),
                        onPressed: () => togglePanel('categories'),
                      ),
                      Expanded(
                        child: Row(
                          children: [
                            Flexible(
                              child: Text(
                                appBarTitle,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: theme.textTheme.titleMedium?.copyWith(
                                  fontWeight: FontWeight.w700,
                                ),
                              ),
                            ),
                            const SizedBox(width: 8),
                            Container(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 8,
                                vertical: 2,
                              ),
                              decoration: BoxDecoration(
                                color:
                                    theme.colorScheme.surfaceContainerHighest,
                                borderRadius: BorderRadius.circular(10),
                              ),
                              child: Text(
                                '${filtered.length}',
                                style: theme.textTheme.labelSmall?.copyWith(
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                      IconButton(
                        tooltip: detailSidebarCollapsed
                            ? ui(context, "展开详情侧栏")
                            : ui(context, "折叠详情侧栏"),
                        visualDensity: VisualDensity.compact,
                        icon: const Icon(Icons.view_sidebar_outlined, size: 20),
                        onPressed: () => togglePanel('details'),
                      ),
                      if (_syncing)
                        const Padding(
                          padding: EdgeInsets.symmetric(horizontal: 6),
                          child: SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          ),
                        )
                      else
                        IconButton(
                          tooltip:
                              themeState.syncConfig.formattedLastSyncAt != null
                              ? ui(context, "立即同步（最近同步：{0}）", [
                                  themeState.syncConfig.formattedLastSyncAt,
                                ])
                              : ui(context, "立即同步"),
                          visualDensity: VisualDensity.compact,
                          icon: const Icon(Icons.cloud_sync_outlined, size: 19),
                          onPressed: _triggerQuickSync,
                        ),
                      IconButton(
                        tooltip: ui(context, "排序方式"),
                        visualDensity: VisualDensity.compact,
                        icon: const Icon(Icons.sort_rounded, size: 19),
                        onPressed: _showSortDialog,
                      ),
                      IconButton(
                        tooltip: ui(context, "密码历史记录"),
                        visualDensity: VisualDensity.compact,
                        icon: const Icon(Icons.history_rounded, size: 19),
                        onPressed: _showGlobalPasswordHistory,
                      ),
                      if (!isTrash) ...[
                        const SizedBox(width: 4),
                        FilledButton.icon(
                          style: FilledButton.styleFrom(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 12,
                              vertical: 8,
                            ),
                            minimumSize: const Size(0, 34),
                            textStyle: const TextStyle(
                              fontSize: 13,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          onPressed: _openTemplatePickerDialog,
                          icon: const Icon(Icons.add_rounded, size: 17),
                          label: Text(ui(context, "新建")),
                        ),
                      ],
                    ],
                  ),
                ),
              if (session.corruptedItemIds.isNotEmpty)
                MaterialBanner(
                  content: Text(
                    ui(context, "检测到 {0} 条记录密文异常，已安全跳过以免影响其他数据。", [
                      session.corruptedItemIds.length,
                    ]),
                  ),
                  leading: Icon(
                    Icons.warning_amber_rounded,
                    color: theme.colorScheme.error,
                  ),
                  actions: const [SizedBox.shrink()],
                ),
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 4, 16, 10),
                child: Card(
                  child: TextField(
                    controller: _searchController,
                    onChanged: (value) {
                      _searchDebounce?.cancel();
                      final next = value.trim().toLowerCase();
                      if (next.isEmpty && _searchQuery.isNotEmpty) {
                        setState(() => _searchQuery = '');
                        return;
                      }
                      _searchDebounce = Timer(
                        const Duration(milliseconds: 150),
                        () {
                          if (!mounted) return;
                          if (_searchQuery != next) {
                            setState(() => _searchQuery = next);
                          }
                        },
                      );
                    },
                    decoration: InputDecoration(
                      hintText: ui(context, "搜索密码、账号、标签..."),
                      prefixIcon: const Icon(Icons.search_rounded, size: 20),
                      suffixIcon: _searchController.text.isNotEmpty
                          ? IconButton(
                              icon: const Icon(Icons.clear_rounded, size: 18),
                              onPressed: () {
                                _searchDebounce?.cancel();
                                _searchController.clear();
                                setState(() => _searchQuery = '');
                              },
                            )
                          : null,
                      border: InputBorder.none,
                      contentPadding: const EdgeInsets.symmetric(
                        horizontal: 14,
                        vertical: 12,
                      ),
                    ),
                  ),
                ),
              ),
              Expanded(
                child: filtered.isEmpty
                    ? Center(
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Icon(
                              isTrash
                                  ? Icons.delete_sweep_outlined
                                  : Icons.enhanced_encryption_outlined,
                              size: 56,
                              color: theme.colorScheme.outline,
                            ),
                            const SizedBox(height: 12),
                            Text(
                              isTrash
                                  ? ui(context, "回收站为空")
                                  : ui(context, "暂无符合条件的条目"),
                              style: theme.textTheme.bodyLarge?.copyWith(
                                color: theme.colorScheme.onSurfaceVariant,
                              ),
                            ),
                          ],
                        ),
                      )
                    : Row(
                        children: [
                          Expanded(
                            child: ScrollablePositionedList.builder(
                              itemScrollController: _itemScroll,
                              padding: const EdgeInsets.fromLTRB(16, 2, 2, 116),
                              itemCount: filtered.length,
                              itemBuilder: (context, index) {
                                final item = filtered[index];
                                final payload = item.payload;
                                final subtitle = payload.username.isNotEmpty
                                    ? payload.username
                                    : (payload.tags.isNotEmpty
                                          ? payload.tags.join(' · ')
                                          : ui(context, item.type.labelZh));
                                final boundApp = _resolveItemApp(item);
                                final isDesktopSelected =
                                    isWideSplit &&
                                    _desktopSelectedItemId == item.id;
                                final isRevealed = _revealedItemId == item.id;
                                return Padding(
                                  key: ValueKey(item.id),
                                  padding: const EdgeInsets.only(bottom: 10),
                                  child: _SwipeRevealDeleteTile(
                                    key: ValueKey(
                                      'vault-item-${item.id}-${isTrash ? 'trash' : 'active'}',
                                    ),
                                    isRevealed: isRevealed,
                                    actionLabel: isTrash
                                        ? ui(context, "永久删除")
                                        : ui(context, "删除"),
                                    actionIcon: isTrash
                                        ? Icons.delete_forever_rounded
                                        : Icons.delete_outline_rounded,
                                    actionWidth: isTrash ? 108 : 88,
                                    onRevealChanged: (open) {
                                      if (open) {
                                        if (_revealedItemId != item.id) {
                                          setState(
                                            () => _revealedItemId = item.id,
                                          );
                                        }
                                      } else if (_revealedItemId == item.id) {
                                        setState(() => _revealedItemId = null);
                                      }
                                    },
                                    onDeletePressed: () =>
                                        _handleRevealDeleteTap(item, isTrash),
                                    child: Card(
                                      margin: EdgeInsets.zero,
                                      color: isDesktopSelected
                                          ? theme.colorScheme.primaryContainer
                                                .withValues(alpha: 0.45)
                                          : null,
                                      shape: isDesktopSelected
                                          ? RoundedRectangleBorder(
                                              borderRadius:
                                                  BorderRadius.circular(20),
                                              side: BorderSide(
                                                color: theme.colorScheme.primary
                                                    .withValues(alpha: 0.7),
                                                width: 1.4,
                                              ),
                                            )
                                          : null,
                                      child: ListTile(
                                        contentPadding:
                                            const EdgeInsets.symmetric(
                                              horizontal: 12,
                                              vertical: 4,
                                            ),
                                        leading:
                                            (boundApp?.iconBytes != null &&
                                                boundApp!.iconBytes!.isNotEmpty)
                                            ? ClipRRect(
                                                borderRadius:
                                                    BorderRadius.circular(10),
                                                child: Image.memory(
                                                  boundApp.iconBytes!,
                                                  width: 42,
                                                  height: 42,
                                                  cacheWidth:
                                                      (42 *
                                                              MediaQuery.devicePixelRatioOf(
                                                                context,
                                                              ))
                                                          .round()
                                                          .clamp(42, 168),
                                                  cacheHeight:
                                                      (42 *
                                                              MediaQuery.devicePixelRatioOf(
                                                                context,
                                                              ))
                                                          .round()
                                                          .clamp(42, 168),
                                                  fit: BoxFit.cover,
                                                  gaplessPlayback: true,
                                                ),
                                              )
                                            : CircleAvatar(
                                                backgroundColor:
                                                    VaultCardStyle.parseHex(
                                                      item.payload.colorHex,
                                                    ) ??
                                                    theme
                                                        .colorScheme
                                                        .primaryContainer,
                                                child: Icon(
                                                  VaultCardStyle.iconByName(
                                                        item.payload.iconName,
                                                      ) ??
                                                      item.type.icon,
                                                  color:
                                                      item.payload.colorHex !=
                                                          null
                                                      ? Colors.white
                                                      : theme
                                                            .colorScheme
                                                            .onPrimaryContainer,
                                                ),
                                              ),
                                        title: Text(
                                          item.payload.title.isEmpty
                                              ? ui(context, "未命名条目")
                                              : item.payload.title,
                                          softWrap: true,
                                          maxLines: 3,
                                          style: const TextStyle(
                                            fontWeight: FontWeight.w500,
                                          ),
                                        ),
                                        subtitle: Text(
                                          payload.passkeys.isEmpty
                                              ? subtitle
                                              : ui(context, "通行密钥 · {0}", [
                                                  subtitle,
                                                ]),
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                        ),
                                        trailing: Row(
                                          mainAxisSize: MainAxisSize.min,
                                          children: [
                                            if (item
                                                    .payload
                                                    .password
                                                    .isNotEmpty &&
                                                !isTrash)
                                              IconButton(
                                                tooltip: ui(context, "复制密码"),
                                                visualDensity:
                                                    VisualDensity.compact,
                                                constraints:
                                                    const BoxConstraints(
                                                      minWidth: 34,
                                                      minHeight: 34,
                                                    ),
                                                icon: const Icon(
                                                  Icons.copy_rounded,
                                                  size: 19,
                                                ),
                                                onPressed: () async {
                                                  final sec = ref.read(
                                                    androidSecurityProvider,
                                                  );
                                                  await sec.copySensitive(
                                                    item.payload.password,
                                                  );
                                                  if (context.mounted) {
                                                    ScaffoldMessenger.of(
                                                      context,
                                                    ).showSnackBar(
                                                      SnackBar(
                                                        content: Text(
                                                          ui(context, "密码 {0}", [
                                                            ui(
                                                              context,
                                                              sec.copyFeedbackText,
                                                            ),
                                                          ]),
                                                        ),
                                                      ),
                                                    );
                                                  }
                                                },
                                              ),
                                            IconButton(
                                              tooltip: item.isFavorite
                                                  ? ui(context, "取消收藏")
                                                  : ui(context, "收藏"),
                                              visualDensity:
                                                  VisualDensity.compact,
                                              constraints: const BoxConstraints(
                                                minWidth: 34,
                                                minHeight: 34,
                                              ),
                                              icon: Icon(
                                                item.isFavorite
                                                    ? Icons.star_rounded
                                                    : Icons
                                                          .star_outline_rounded,
                                                size: 19,
                                                color: item.isFavorite
                                                    ? Colors.amber.shade700
                                                    : theme.colorScheme.outline,
                                              ),
                                              onPressed: () => ref
                                                  .read(
                                                    vaultSessionProvider
                                                        .notifier,
                                                  )
                                                  .toggleFavorite(item.id),
                                            ),
                                          ],
                                        ),
                                        onTap: () {
                                          if (_revealedItemId != null) {
                                            setState(
                                              () => _revealedItemId = null,
                                            );
                                            return;
                                          }
                                          final isSplit =
                                              MediaQuery.of(context)
                                                  .size
                                                  .width >=
                                              900;
                                          if (isSplit &&
                                              !detailSidebarCollapsed) {
                                            setState(
                                              () => _desktopSelectedItemId =
                                                  item.id,
                                            );
                                          } else {
                                            Navigator.of(context).push(
                                              ItemDetailScreen.route(
                                                context,
                                                item.id,
                                              ),
                                            );
                                          }
                                        },
                                      ),
                                    ),
                                  ),
                                );
                              },
                            ),
                          ),
                          Padding(
                            padding: const EdgeInsets.only(
                              right: 4,
                              bottom: 68,
                            ),
                            child: _VaultLetterIndex(
                              available: letterIndexes.keys.toSet(),
                              onSelected: (letter) {
                                final index = letterIndexes[letter];
                                if (index != null && _itemScroll.isAttached) {
                                  _itemScroll.jumpTo(index: index);
                                }
                              },
                            ),
                          ),
                        ],
                      ),
              ),
            ],
          );

          return Stack(
            children: [
              if (isWideSplit)
                Row(
                  children: [
                    if (isThreePaneDesktop && !categorySidebarCollapsed) ...[
                      SizedBox(
                        width: 224,
                        child: buildCategorySidebar(isDrawer: false),
                      ),
                      const VerticalDivider(width: 1, thickness: 0.6),
                    ],
                    if (detailSidebarCollapsed)
                      Expanded(
                        child: KeyedSubtree(
                          key: _listColumnKey,
                          child: listColumn,
                        ),
                      )
                    else ...[
                      SizedBox(
                        width: isThreePaneDesktop ? 344 : 380,
                        child: KeyedSubtree(
                          key: _listColumnKey,
                          child: listColumn,
                        ),
                      ),
                      const VerticalDivider(width: 1, thickness: 0.6),
                      Expanded(
                        child:
                            _desktopSelectedItemId != null &&
                                filtered.any(
                                  (i) => i.id == _desktopSelectedItemId,
                                )
                            ? ItemDetailScreen(
                                key: ValueKey(_desktopSelectedItemId),
                                itemId: _desktopSelectedItemId!,
                              )
                            : Center(
                                child: ConstrainedBox(
                                  constraints: const BoxConstraints(
                                    maxWidth: 420,
                                  ),
                                  child: Padding(
                                    padding: const EdgeInsets.all(32),
                                    child: Column(
                                      mainAxisSize: MainAxisSize.min,
                                      children: [
                                        ClipRRect(
                                          borderRadius: BorderRadius.circular(
                                            22,
                                          ),
                                          child: Image.asset(
                                            'assets/icon/safecode_icon.png',
                                            width: 68,
                                            height: 68,
                                            fit: BoxFit.cover,
                                            errorBuilder: (_, _, _) => Icon(
                                              Icons.shield_rounded,
                                              size: 56,
                                              color: theme.colorScheme.primary,
                                            ),
                                          ),
                                        ),
                                        const SizedBox(height: 18),
                                        Text(
                                          ui(context, "选择一个条目查看详情"),
                                          style: theme.textTheme.titleMedium
                                              ?.copyWith(
                                                fontWeight: FontWeight.w700,
                                              ),
                                        ),
                                        const SizedBox(height: 22),
                                        Row(
                                          children: [
                                            Expanded(
                                              child: _DesktopStatChip(
                                                label: ui(context, "全部条目"),
                                                value: '${active.length}',
                                                icon:
                                                    Icons.lock_outline_rounded,
                                              ),
                                            ),
                                            const SizedBox(width: 10),
                                            Expanded(
                                              child: _DesktopStatChip(
                                                label: ui(context, "已收藏"),
                                                value: '$favCount',
                                                icon:
                                                    Icons.star_outline_rounded,
                                              ),
                                            ),
                                            const SizedBox(width: 10),
                                            Expanded(
                                              child: _DesktopStatChip(
                                                label: ui(context, "弱密码"),
                                                value: '${weakIds.length}',
                                                icon: Icons.shield_outlined,
                                                highlightError:
                                                    weakIds.isNotEmpty,
                                              ),
                                            ),
                                          ],
                                        ),
                                        const SizedBox(height: 20),
                                        Wrap(
                                          spacing: 10,
                                          runSpacing: 10,
                                          alignment: WrapAlignment.center,
                                          children: [
                                            FilledButton.icon(
                                              onPressed:
                                                  _openTemplatePickerDialog,
                                              icon: const Icon(
                                                Icons.add_rounded,
                                                size: 18,
                                              ),
                                              label: Text(ui(context, "新建项目")),
                                            ),
                                            OutlinedButton.icon(
                                              onPressed: _openQuickNote,
                                              icon: const Icon(
                                                Icons.note_add_outlined,
                                                size: 18,
                                              ),
                                              label: Text(ui(context, "快速笔记")),
                                            ),
                                          ],
                                        ),
                                      ],
                                    ),
                                  ),
                                ),
                              ),
                      ),
                    ],
                  ],
                )
              else
                KeyedSubtree(key: _listColumnKey, child: listColumn),
              if (_speedDialOpen)
                Positioned.fill(
                  child: GestureDetector(
                    onTap: () => setState(() => _speedDialOpen = false),
                    child: Container(
                      color: Colors.black.withValues(alpha: 0.28),
                    ),
                  ),
                ),
            ],
          );
        },
      ),
      floatingActionButton: (isTrash || isThreePaneDesktop)
          ? null
          : Padding(
              padding: EdgeInsets.only(bottom: themeState.liquidGlass ? 82 : 0),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.end,
                children: [
                  if (_speedDialOpen) ...[
                    _SpeedDialRow(
                      label: ui(context, "添加项目"),
                      icon: Icons.add_card_rounded,
                      color: const Color(0xFF16A34A),
                      onTap: _openTemplatePickerDialog,
                    ),
                    const SizedBox(height: 12),
                    _SpeedDialRow(
                      label: ui(context, "添加备注"),
                      icon: Icons.note_add_rounded,
                      color: const Color(0xFFCA8A04),
                      onTap: _openQuickNote,
                    ),
                    const SizedBox(height: 14),
                  ],
                  FloatingActionButton(
                    onPressed: () =>
                        setState(() => _speedDialOpen = !_speedDialOpen),
                    child: AnimatedRotation(
                      duration: const Duration(milliseconds: 180),
                      turns: _speedDialOpen ? 0.125 : 0,
                      child: const Icon(Icons.add_rounded),
                    ),
                  ),
                ],
              ),
            ),
    );
  }
}

class _VaultLetterIndex extends StatelessWidget {
  const _VaultLetterIndex({required this.available, required this.onSelected});

  static final _letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ#'.split('');
  final Set<String> available;
  final ValueChanged<String> onSelected;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return LayoutBuilder(
      builder: (context, constraints) {
        final height = (constraints.maxHeight / _letters.length).clamp(
          0.0,
          17.0,
        );
        if (height < 5) return const SizedBox.shrink();
        void jump(DragUpdateDetails details) {
          final index = (details.localPosition.dy / height).floor();
          if (index >= 0 && index < _letters.length) {
            onSelected(_letters[index]);
          }
        }

        return GestureDetector(
          behavior: HitTestBehavior.opaque,
          onVerticalDragUpdate: jump,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              for (final letter in _letters)
                Semantics(
                  button: true,
                  enabled: available.contains(letter),
                  label: letter == '#'
                      ? ui(context, "其他首字符")
                      : ui(context, "定位到 {0}", [letter]),
                  child: InkWell(
                    onTap: available.contains(letter)
                        ? () => onSelected(letter)
                        : null,
                    child: SizedBox(
                      width: 24,
                      height: height,
                      child: Center(
                        child: ExcludeSemantics(
                          child: Text(
                            letter,
                            style: TextStyle(
                              fontSize: height <= 11 ? height : 11,
                              color: available.contains(letter)
                                  ? colors.primary
                                  : colors.outline.withValues(alpha: 0.5),
                              fontWeight: FontWeight.w600,
                              height: 1,
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
            ],
          ),
        );
      },
    );
  }
}

class _DrawerSectionHeader extends StatelessWidget {
  const _DrawerSectionHeader(
    this.title, {
    required this.collapsed,
    required this.onToggle,
    this.color,
    this.onEdit,
  });
  final String title;
  final Color? color;
  final VoidCallback? onEdit;
  final bool collapsed;
  final VoidCallback onToggle;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(12, 8, 8, 4),
      child: Row(
        children: [
          Expanded(
            child: InkWell(
              onTap: onToggle,
              borderRadius: BorderRadius.circular(8),
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 8),
                child: Row(
                  children: [
                    Expanded(
                      child: Text(
                        title,
                        style: Theme.of(context).textTheme.labelMedium
                            ?.copyWith(
                              fontWeight: FontWeight.bold,
                              color:
                                  color ??
                                  Theme.of(context)
                                      .colorScheme
                                      .onSurfaceVariant,
                            ),
                      ),
                    ),
                    Icon(
                      collapsed
                          ? Icons.expand_more_rounded
                          : Icons.expand_less_rounded,
                      size: 18,
                      semanticLabel: collapsed
                          ? ui(context, "展开{0}", [title])
                          : ui(context, "折叠{0}", [title]),
                    ),
                  ],
                ),
              ),
            ),
          ),
          if (onEdit != null)
            IconButton(
              tooltip: ui(context, "编辑{0}", [title]),
              visualDensity: VisualDensity.compact,
              constraints: const BoxConstraints(minWidth: 32, minHeight: 32),
              icon: const Icon(Icons.edit_outlined, size: 16),
              onPressed: onEdit,
            ),
        ],
      ),
    );
  }
}

class _DrawerItem extends StatelessWidget {
  const _DrawerItem({
    required this.icon,
    required this.label,
    required this.count,
    required this.selected,
    required this.onTap,
    this.iconColor,
  });

  final IconData icon;
  final String label;
  final int count;
  final bool selected;
  final VoidCallback onTap;
  final Color? iconColor;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return ListTile(
      dense: true,
      selected: selected,
      leading: Icon(
        icon,
        size: 20,
        color: selected ? theme.colorScheme.primary : iconColor,
      ),
      title: Text(label),
      trailing: Text(
        '$count',
        style: theme.textTheme.bodySmall?.copyWith(
          color: selected
              ? theme.colorScheme.primary
              : theme.colorScheme.onSurfaceVariant,
        ),
      ),
      onTap: onTap,
    );
  }
}

class _SpeedDialRow extends StatelessWidget {
  const _SpeedDialRow({
    required this.label,
    required this.icon,
    required this.color,
    required this.onTap,
  });

  final String label;
  final IconData icon;
  final Color color;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Material(
          elevation: 2,
          borderRadius: BorderRadius.circular(8),
          color: Theme.of(context).colorScheme.inverseSurface,
          child: InkWell(
            borderRadius: BorderRadius.circular(8),
            onTap: onTap,
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
              child: Text(
                label,
                style: TextStyle(
                  color: Theme.of(context).colorScheme.onInverseSurface,
                  fontSize: 13,
                  fontWeight: FontWeight.w500,
                ),
              ),
            ),
          ),
        ),
        const SizedBox(width: 10),
        FloatingActionButton.small(
          heroTag: 'sd_$label',
          backgroundColor: color,
          foregroundColor: Colors.white,
          onPressed: onTap,
          child: Icon(icon),
        ),
      ],
    );
  }
}

class _DesktopStatChip extends StatelessWidget {
  const _DesktopStatChip({
    required this.label,
    required this.value,
    required this.icon,
    this.highlightError = false,
  });

  final String label;
  final String value;
  final IconData icon;
  final bool highlightError;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final accent = highlightError
        ? theme.colorScheme.error
        : theme.colorScheme.primary;
    return Card(
      margin: EdgeInsets.zero,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 14),
        child: Column(
          children: [
            Icon(icon, size: 18, color: accent),
            const SizedBox(height: 6),
            Text(
              value,
              style: theme.textTheme.titleLarge?.copyWith(
                fontWeight: FontWeight.w800,
                color: highlightError ? accent : null,
              ),
            ),
            const SizedBox(height: 2),
            Text(
              label,
              style: theme.textTheme.labelSmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// 左滑展开操作按钮组件：滑动后停留在展开态显示删除按钮，点击按钮才执行删除，不会误滑直接删掉。
class _SwipeRevealDeleteTile extends StatefulWidget {
  const _SwipeRevealDeleteTile({
    super.key,
    required this.child,
    required this.isRevealed,
    required this.actionLabel,
    required this.actionIcon,
    required this.onRevealChanged,
    required this.onDeletePressed,
    this.actionWidth = 88,
  });

  final Widget child;
  final bool isRevealed;
  final String actionLabel;
  final IconData actionIcon;
  final double actionWidth;
  final ValueChanged<bool> onRevealChanged;
  final VoidCallback onDeletePressed;

  @override
  State<_SwipeRevealDeleteTile> createState() => _SwipeRevealDeleteTileState();
}

class _SwipeRevealDeleteTileState extends State<_SwipeRevealDeleteTile>
    with SingleTickerProviderStateMixin {
  late final AnimationController _controller;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 180),
      value: widget.isRevealed ? 1.0 : 0.0,
    );
  }

  @override
  void didUpdateWidget(covariant _SwipeRevealDeleteTile oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.isRevealed != oldWidget.isRevealed) {
      if (widget.isRevealed) {
        _controller.animateTo(1.0, curve: Curves.easeOutCubic);
      } else {
        _controller.animateTo(0.0, curve: Curves.easeOutCubic);
      }
    }
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _handleDragUpdate(DragUpdateDetails details) {
    final delta = details.primaryDelta ?? 0;
    final next = (_controller.value - delta / widget.actionWidth).clamp(
      0.0,
      1.0,
    );
    _controller.value = next;
  }

  void _handleDragEnd(DragEndDetails details) {
    final velocity = details.primaryVelocity ?? 0;
    final shouldOpen =
        velocity < -240 || (velocity <= 240 && _controller.value >= 0.4);
    if (shouldOpen) {
      _controller.animateTo(1.0, curve: Curves.easeOutCubic);
      if (!widget.isRevealed) {
        widget.onRevealChanged(true);
      }
    } else {
      _controller.animateTo(0.0, curve: Curves.easeOutCubic);
      if (widget.isRevealed) {
        widget.onRevealChanged(false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return GestureDetector(
      behavior: HitTestBehavior.opaque,
      onHorizontalDragUpdate: _handleDragUpdate,
      onHorizontalDragEnd: _handleDragEnd,
      child: ClipRRect(
        borderRadius: BorderRadius.circular(20),
        child: AnimatedBuilder(
          animation: _controller,
          builder: (context, child) {
            final revealPx = _controller.value * widget.actionWidth;
            return Stack(
              children: [
                if (revealPx > 0.5)
                  Positioned.fill(
                    child: Align(
                      alignment: Alignment.centerRight,
                      child: SizedBox(
                        width: widget.actionWidth,
                        height: double.infinity,
                        child: Material(
                          color: theme.colorScheme.error,
                          child: InkWell(
                            onTap: widget.onDeletePressed,
                            child: Column(
                              mainAxisAlignment: MainAxisAlignment.center,
                              children: [
                                Icon(
                                  widget.actionIcon,
                                  color: theme.colorScheme.onError,
                                  size: 20,
                                ),
                                const SizedBox(height: 2),
                                Text(
                                  widget.actionLabel,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: TextStyle(
                                    color: theme.colorScheme.onError,
                                    fontSize: 12,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                Transform.translate(offset: Offset(-revealPx, 0), child: child),
              ],
            );
          },
          child: widget.child,
        ),
      ),
    );
  }
}
