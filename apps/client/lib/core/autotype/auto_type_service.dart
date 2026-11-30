import 'package:flutter/services.dart';

import '../vault/vault_models.dart';

class AutoTypeTriggerEvent {
  const AutoTypeTriggerEvent({
    required this.windowTitle,
    required this.processName,
  });

  final String windowTitle;
  final String processName;
}

/// 桌面端 KeePassXC 风格全局快捷键 Auto-Type 服务（默认 Ctrl+Shift+A）。
class AutoTypeService {
  static const MethodChannel channel = MethodChannel(
    'com.safecode.safecode/autotype',
  );

  static const String defaultSequence = '{USERNAME}{TAB}{PASSWORD}{ENTER}';

  /// 按当前前台窗口标题与进程名智能匹配保险库条目（高相关度排前）。
  static List<VaultItem> matchItems(
    List<VaultItem> items, {
    required String windowTitle,
    required String processName,
  }) {
    final normTitle = windowTitle.toLowerCase();
    final normProc = processName.toLowerCase().replaceAll('.exe', '');

    final scored = <({VaultItem item, int score})>[];
    for (final item in items) {
      if (item.isDeleted ||
          item.payload.isArchived ||
          !item.payload.allowAutofill) {
        continue;
      }
      if (item.type != VaultItemType.websiteLogin &&
          item.type != VaultItemType.appLogin) {
        continue;
      }
      final p = item.payload;
      if (p.username.isEmpty && p.password.isEmpty) continue;

      var score = 0;
      final itemTitle = p.title.trim().toLowerCase();
      if (itemTitle.length >= 2 && normTitle.contains(itemTitle)) {
        score += 100;
      }
      if (normProc.length >= 2 &&
          (itemTitle.contains(normProc) ||
              p.urls.any((u) => u.toLowerCase().contains(normProc)))) {
        score += 60;
      }
      for (final rawUrl in p.urls) {
        final uri = Uri.tryParse(
          rawUrl.contains('://') ? rawUrl : 'https://$rawUrl',
        );
        final host =
            uri?.host.toLowerCase().replaceFirst(RegExp(r'^www\.'), '') ?? '';
        if (host.length >= 3) {
          final base = host.split('.').first;
          if (normTitle.contains(host)) {
            score += 120;
          } else if (base.length >= 3 && normTitle.contains(base)) {
            score += 80;
          }
        }
      }
      if (score > 0) {
        scored.add((item: item, score: score));
      }
    }

    scored.sort((a, b) => b.score.compareTo(a.score));
    return scored.map((e) => e.item).toList();
  }

  /// 将模板转换为键入文本和键盘操作，账号或密码中的括号保持原样。
  static List<Map<String, Object>> expandSequence(
    String template, {
    required String username,
    required String password,
  }) {
    final tokens = <Map<String, Object>>[];
    final pattern = RegExp(r'\{(USERNAME|PASSWORD|TAB|ENTER|DELAY:\d+)\}');
    var cursor = 0;
    for (final match in pattern.allMatches(template)) {
      if (match.start > cursor) {
        tokens.add({'text': template.substring(cursor, match.start)});
      }
      final tag = match.group(1)!;
      switch (tag) {
        case 'USERNAME':
          if (username.isNotEmpty) tokens.add({'text': username});
        case 'PASSWORD':
          if (password.isNotEmpty) tokens.add({'text': password});
        case 'TAB':
        case 'ENTER':
          tokens.add({'key': tag});
        default:
          final delay = int.tryParse(tag.substring(6));
          if (delay != null && delay <= 5000) tokens.add({'delay': delay});
      }
      cursor = match.end;
    }
    if (cursor < template.length) {
      tokens.add({'text': template.substring(cursor)});
    }
    return tokens;
  }

  static Future<bool> performAutoType({
    required int requestId,
    required String username,
    required String password,
    String sequence = defaultSequence,
  }) async {
    try {
      final tokens = expandSequence(
        sequence,
        username: username,
        password: password,
      );
      return (await channel.invokeMethod<bool>('performAutoType', {
            'requestId': requestId,
            'tokens': tokens,
          })) ??
          false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }
}
