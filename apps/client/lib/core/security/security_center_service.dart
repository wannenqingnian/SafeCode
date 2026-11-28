import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart' as crypto;

import '../crypto/password_generator.dart';
import '../vault/vault_models.dart';

class SecurityAuditReport {
  const SecurityAuditReport({
    required this.totalChecked,
    required this.securityScore,
    required this.weakItems,
    required this.reusedGroups,
    required this.staleItems,
    this.breachedCounts = const {},
  });

  final int totalChecked;
  /// 0..100 保险库综合安全评分
  final int securityScore;
  final List<VaultItem> weakItems;
  final List<List<VaultItem>> reusedGroups;
  final List<VaultItem> staleItems;
  /// `Map<itemId, breachExposureCount>`
  final Map<String, int> breachedCounts;

  int get reusedItemCount =>
      reusedGroups.fold<int>(0, (sum, group) => sum + group.length);
}

typedef HibpRangeFetcher = Future<String> Function(String sha1Prefix5);

/// 安全中心分析引擎（弱密码、重复密码、长期未更新、安全评分、k-Anonymity 泄露检测）
class SecurityCenterService {
  SecurityCenterService({
    PasswordGenerator? passwordGenerator,
    HibpRangeFetcher? hibpFetcher,
  })  : _generator = passwordGenerator ?? PasswordGenerator(),
        _hibpFetcher = hibpFetcher ?? _defaultHibpFetch;

  final PasswordGenerator _generator;
  final HibpRangeFetcher _hibpFetcher;

  static const Duration staleThreshold = Duration(days: 180);

  SecurityAuditReport analyzeLocal(
    List<VaultItem> items, {
    DateTime? now,
    Map<String, int> breachedCounts = const {},
  }) {
    final activeWithPassword = items
        .where((i) => !i.isDeleted && i.payload.password.isNotEmpty)
        .toList();
    if (activeWithPassword.isEmpty) {
      return const SecurityAuditReport(
        totalChecked: 0,
        securityScore: 100,
        weakItems: [],
        reusedGroups: [],
        staleItems: [],
      );
    }

    final current = now ?? DateTime.now().toUtc();
    final weakItems = <VaultItem>[];
    final staleItems = <VaultItem>[];
    final byPassword = <String, List<VaultItem>>{};

    for (final item in activeWithPassword) {
      final pwd = item.payload.password;
      final strength = _generator.evaluateStrength(pwd);
      if (strength.score < 50) {
        weakItems.add(item);
      }
      if (current.difference(item.updatedAt) > staleThreshold) {
        staleItems.add(item);
      }
      byPassword.putIfAbsent(pwd, () => <VaultItem>[]).add(item);
    }

    final reusedGroups =
        byPassword.values.where((group) => group.length > 1).toList();

    // 综合安全评分计算 (0..100)
    final total = activeWithPassword.length;
    final weakPenalty = (weakItems.length / total) * 40.0;
    final reusedCount =
        reusedGroups.fold<int>(0, (sum, g) => sum + g.length);
    final reusedPenalty = (reusedCount / total) * 35.0;
    final stalePenalty = (staleItems.length / total) * 15.0;
    final breachedPenalty =
        (breachedCounts.length / total) * 45.0;

    final score = (100.0 - weakPenalty - reusedPenalty - stalePenalty - breachedPenalty)
        .round()
        .clamp(0, 100);

    return SecurityAuditReport(
      totalChecked: total,
      securityScore: score,
      weakItems: weakItems,
      reusedGroups: reusedGroups,
      staleItems: staleItems,
      breachedCounts: breachedCounts,
    );
  }

  /// k-Anonymity 泄露密码检测（仅向第三方发送 SHA-1 前 5 位，绝不发送完整密码或完整哈希）
  Future<Map<String, int>> checkBreachesKAnonymity(List<VaultItem> items) async {
    final active = items
        .where((i) => !i.isDeleted && i.payload.password.isNotEmpty)
        .toList();
    final prefixCache = <String, Map<String, int>>{};
    final breached = <String, int>{};

    for (final item in active) {
      final hash = await crypto.Sha1().hash(utf8.encode(item.payload.password));
      final sha1Hex = hash.bytes
          .map((b) => b.toRadixString(16).padLeft(2, '0'))
          .join()
          .toUpperCase();
      final prefix5 = sha1Hex.substring(0, 5);
      final suffix35 = sha1Hex.substring(5);

      var suffixMap = prefixCache[prefix5];
      if (suffixMap == null) {
        final responseBody = await _hibpFetcher(prefix5);
        suffixMap = _parseHibpRangeBody(responseBody);
        prefixCache[prefix5] = suffixMap;
      }

      final count = suffixMap[suffix35] ?? 0;
      if (count > 0) {
        breached[item.id] = count;
      }
    }
    return breached;
  }

  static Map<String, int> _parseHibpRangeBody(String body) {
    final map = <String, int>{};
    for (final line in const LineSplitter().convert(body)) {
      final parts = line.trim().split(':');
      if (parts.length == 2) {
        final count = int.tryParse(parts[1].trim()) ?? 0;
        if (count > 0) {
          map[parts[0].trim().toUpperCase()] = count;
        }
      }
    }
    return map;
  }

  static Future<String> _defaultHibpFetch(String prefix5) async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 10);
    try {
      final uri = Uri.https('api.pwnedpasswords.com', '/range/$prefix5');
      final req = await client.getUrl(uri);
      req.headers.set('Add-Padding', 'true');
      req.headers.set('User-Agent', 'SafeCode-Android-kAnon');
      final resp = await req.close();
      if (resp.statusCode != 200) {
        throw HttpException('HIBP 查询失败: HTTP ${resp.statusCode}');
      }
      return await utf8.decodeStream(resp);
    } finally {
      client.close(force: true);
    }
  }
}
