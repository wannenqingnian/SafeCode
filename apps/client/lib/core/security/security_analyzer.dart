import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart' as crypto;

import '../crypto/password_generator.dart';
import '../vault/vault_models.dart';

class VaultSecurityReport {
  const VaultSecurityReport({
    required this.score,
    required this.totalPasswords,
    required this.weakItems,
    required this.reusedGroups,
    required this.staleItems,
    required this.totpItems,
  });

  final int score;
  final int totalPasswords;
  final List<VaultItem> weakItems;
  final List<List<VaultItem>> reusedGroups;
  final List<VaultItem> staleItems;
  final List<VaultItem> totpItems;
}

class BreachCheckResult {
  const BreachCheckResult({
    required this.item,
    required this.breachCount,
  });

  final VaultItem item;
  final int breachCount;
}

/// 保险库安全检测引擎（弱密码、重复密码、长期未更新、安全评分、k-Anonymity 泄露检测）
class SecurityAnalyzer {
  SecurityAnalyzer({PasswordGenerator? generator})
      : _generator = generator ?? PasswordGenerator();

  final PasswordGenerator _generator;

  VaultSecurityReport analyze(
    List<VaultItem> allItems, {
    int staleThresholdDays = 180,
    DateTime? now,
  }) {
    final active = allItems.where((i) => !i.isDeleted).toList();
    final withPwd =
        active.where((i) => i.payload.password.trim().isNotEmpty).toList();
    final totpItems =
        active.where((i) => i.payload.totpUri.trim().isNotEmpty).toList();

    final weak = <VaultItem>[];
    final byPassword = <String, List<VaultItem>>{};
    final stale = <VaultItem>[];
    final referenceNow = (now ?? DateTime.now().toUtc());

    for (final item in withPwd) {
      final pwd = item.payload.password;
      final eval = _generator.evaluateStrength(pwd);
      if (eval.score < 50) {
        weak.add(item);
      }
      byPassword.putIfAbsent(pwd, () => []).add(item);

      final lastChanged = item.payload.passwordHistory.isNotEmpty
          ? item.payload.passwordHistory.first.changedAt
          : item.updatedAt;
      if (referenceNow.difference(lastChanged).inDays >= staleThresholdDays) {
        stale.add(item);
      }
    }

    final reusedGroups =
        byPassword.values.where((group) => group.length > 1).toList();

    int score = 100;
    if (withPwd.isNotEmpty) {
      final weakPenalty = (weak.length / withPwd.length) * 45;
      final reusedCount =
          reusedGroups.fold<int>(0, (sum, g) => sum + g.length);
      final reusedPenalty = (reusedCount / withPwd.length) * 35;
      final stalePenalty = (stale.length / withPwd.length) * 20;
      score = (100 - weakPenalty - reusedPenalty - stalePenalty)
          .round()
          .clamp(0, 100);
    }

    return VaultSecurityReport(
      score: score,
      totalPasswords: withPwd.length,
      weakItems: weak,
      reusedGroups: reusedGroups,
      staleItems: stale,
      totpItems: totpItems,
    );
  }

  /// k-Anonymity 泄露密码检测（HIBP Range API）：仅发送 SHA-1 前 5 位，绝不发送完整密码或完整哈希
  Future<int> checkPasswordBreachCount(
    String password, {
    Future<String> Function(String prefix5)? rangeFetcher,
  }) async {
    if (password.isEmpty) return 0;
    final digest = await crypto.Sha1().hash(utf8.encode(password));
    final hex = digest.bytes
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join()
        .toUpperCase();
    final prefix = hex.substring(0, 5);
    final suffix = hex.substring(5);

    final body = rangeFetcher != null
        ? await rangeFetcher(prefix)
        : await _fetchHibpRange(prefix);

    for (final line in const LineSplitter().convert(body)) {
      final parts = line.split(':');
      if (parts.length == 2 && parts[0].trim().toUpperCase() == suffix) {
        return int.tryParse(parts[1].trim()) ?? 0;
      }
    }
    return 0;
  }

  Future<String> _fetchHibpRange(String prefix5) async {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 8);
    try {
      final uri = Uri.parse('https://api.pwnedpasswords.com/range/$prefix5');
      final req = await client.getUrl(uri);
      req.headers.set('Add-Padding', 'true');
      req.headers.set('User-Agent', 'SafeCode-Android');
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
