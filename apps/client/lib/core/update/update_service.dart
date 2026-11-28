import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

class UpdateAsset {
  const UpdateAsset({
    required this.name,
    required this.downloadUrl,
    required this.sizeBytes,
  });

  final String name;
  final String downloadUrl;
  final int sizeBytes;

  String get formattedSize {
    if (sizeBytes <= 0) return '';
    if (sizeBytes >= 1024 * 1024) {
      return '${(sizeBytes / (1024 * 1024)).toStringAsFixed(2)} MB';
    }
    return '${(sizeBytes / 1024).toStringAsFixed(1)} KB';
  }
}

class UpdateCheckResult {
  const UpdateCheckResult({
    required this.currentVersion,
    required this.latestVersion,
    required this.hasUpdate,
    required this.releaseUrl,
    required this.releaseNotes,
    this.publishedAt,
    this.recommendedAsset,
    this.assets = const [],
  });

  final String currentVersion;
  final String latestVersion;
  final bool hasUpdate;
  final String releaseUrl;
  final String releaseNotes;
  final DateTime? publishedAt;
  final UpdateAsset? recommendedAsset;
  final List<UpdateAsset> assets;
}

class UpdateService {
  UpdateService({HttpClient? httpClient}) : _injectedClient = httpClient;

  static const String currentVersion = '0.1.8';
  static const String repoOwner = 'wannenqingnian';
  static const String repoName = 'SafeCode';
  static const String releasesPageUrl =
      'https://github.com/$repoOwner/$repoName/releases';
  static const String latestReleaseApiUrl =
      'https://api.github.com/repos/$repoOwner/$repoName/releases/latest';

  final HttpClient? _injectedClient;

  /// 比较两个语义化版本号，返回 >0 表示 [latest] 更新，0 表示相同，<0 表示更旧
  static int compareVersions(String current, String latest) {
    final c = _parseVersionParts(current);
    final l = _parseVersionParts(latest);
    final len = c.length > l.length ? c.length : l.length;
    for (var i = 0; i < len; i++) {
      final cv = i < c.length ? c[i] : 0;
      final lv = i < l.length ? l[i] : 0;
      if (lv != cv) return lv.compareTo(cv);
    }
    return 0;
  }

  static List<int> _parseVersionParts(String raw) {
    final cleaned = raw.trim().replaceFirst(RegExp(r'^[vV]'), '');
    final core = cleaned.split(RegExp(r'[-+]')).first;
    return core
        .split('.')
        .map((part) => int.tryParse(part.trim()) ?? 0)
        .toList();
  }

  /// 根据当前平台从 Release 资产中选择最匹配的下载包
  static UpdateAsset? pickPlatformAsset(
    List<UpdateAsset> assets, {
    String? platformOverride,
  }) {
    if (assets.isEmpty) return null;
    final os = (platformOverride ?? Platform.operatingSystem).toLowerCase();

    UpdateAsset? findBySuffixes(List<String> suffixes) {
      for (final suffix in suffixes) {
        for (final a in assets) {
          if (a.name.toLowerCase().endsWith(suffix)) return a;
        }
      }
      return null;
    }

    return switch (os) {
      'android' => findBySuffixes(['android-arm64.apk', '.apk']),
      'windows' => findBySuffixes([
          'windows-x64-setup.exe',
          'windows-x64-portable.zip',
          '.exe',
        ]),
      'linux' => findBySuffixes(['linux-x64.tar.gz', '.appimage', '.tar.gz']),
      'macos' => findBySuffixes(['macos.dmg', '.dmg', 'macos.zip']),
      _ => null,
    };
  }

  /// 解析 GitHub Releases API JSON 响应
  static UpdateCheckResult parseReleaseJson(
    Map<String, dynamic> json, {
    String current = currentVersion,
    String? platformOverride,
  }) {
    final tagName = (json['tag_name'] as String? ?? '').trim();
    final latestVersion = tagName.replaceFirst(RegExp(r'^[vV]'), '');
    final htmlUrl =
        (json['html_url'] as String? ?? releasesPageUrl).trim();
    final body = (json['body'] as String? ?? '').trim();
    final publishedAt =
        DateTime.tryParse(json['published_at'] as String? ?? '');

    final rawAssets = (json['assets'] as List<dynamic>? ?? const [])
        .whereType<Map<String, dynamic>>();
    final assets = rawAssets
        .map(
          (a) => UpdateAsset(
            name: (a['name'] as String? ?? '').trim(),
            downloadUrl: (a['browser_download_url'] as String? ?? '').trim(),
            sizeBytes: (a['size'] as num?)?.toInt() ?? 0,
          ),
        )
        .where((a) => a.name.isNotEmpty && a.downloadUrl.isNotEmpty)
        .toList();

    final hasUpdate = latestVersion.isNotEmpty &&
        compareVersions(current, latestVersion) > 0;

    return UpdateCheckResult(
      currentVersion: current,
      latestVersion: latestVersion.isEmpty ? current : latestVersion,
      hasUpdate: hasUpdate,
      releaseUrl: htmlUrl,
      releaseNotes: body,
      publishedAt: publishedAt,
      recommendedAsset: pickPlatformAsset(
        assets,
        platformOverride: platformOverride,
      ),
      assets: assets,
    );
  }

  /// 请求 GitHub Releases 最新版本信息
  Future<UpdateCheckResult> checkForUpdate({
    String current = currentVersion,
  }) async {
    final client = _injectedClient ??
        (HttpClient()..connectionTimeout = const Duration(seconds: 10));
    try {
      final req = await client.getUrl(Uri.parse(latestReleaseApiUrl));
      req.headers.set('User-Agent', 'SafeCode/$current');
      req.headers.set('Accept', 'application/vnd.github+json');
      final resp = await req.close().timeout(const Duration(seconds: 12));
      final bodyStr = await resp.transform(utf8.decoder).join();

      if (resp.statusCode == 404) {
        return UpdateCheckResult(
          currentVersion: current,
          latestVersion: current,
          hasUpdate: false,
          releaseUrl: releasesPageUrl,
          releaseNotes: '当前仓库尚未发布正式版本。',
        );
      }
      if (resp.statusCode < 200 || resp.statusCode >= 300) {
        throw HttpException(
          'GitHub 更新服务器返回 HTTP ${resp.statusCode}',
          uri: Uri.parse(latestReleaseApiUrl),
        );
      }
      final decoded = jsonDecode(bodyStr);
      if (decoded is! Map<String, dynamic>) {
        throw const FormatException('更新接口返回格式异常');
      }
      return parseReleaseJson(decoded, current: current);
    } finally {
      if (_injectedClient == null) {
        client.close(force: true);
      }
    }
  }

  /// 将新版本安装包直接下载到本地目录，并通过 [onProgress] 汇报 (已下载字节, 总字节)
  Future<File> downloadAsset(
    UpdateAsset asset, {
    void Function(int received, int total)? onProgress,
    bool Function()? isCancelled,
    Directory? targetDirOverride,
  }) async {
    Directory targetDir;
    if (targetDirOverride != null) {
      targetDir = targetDirOverride;
    } else if (Platform.isAndroid) {
      final tmp = await getTemporaryDirectory();
      targetDir = Directory(p.join(tmp.path, 'updates'));
    } else {
      targetDir = await getDownloadsDirectory() ??
          await getApplicationDocumentsDirectory();
    }
    if (!await targetDir.exists()) {
      await targetDir.create(recursive: true);
    }
    final safeName = asset.name.replaceAll(RegExp(r'[\\/:*?"<>|]'), '_');
    final destFile = File(p.join(targetDir.path, safeName));
    final tempFile = File('${destFile.path}.downloading');

    final client = _injectedClient ??
        (HttpClient()..connectionTimeout = const Duration(seconds: 20));
    try {
      final req = await client.getUrl(Uri.parse(asset.downloadUrl));
      req.headers.set('User-Agent', 'SafeCode/$currentVersion');
      final resp = await req.close().timeout(const Duration(seconds: 30));
      if (resp.statusCode < 200 || resp.statusCode >= 300) {
        await resp.drain<void>();
        throw HttpException(
          '安装包下载失败 (HTTP ${resp.statusCode})',
          uri: Uri.parse(asset.downloadUrl),
        );
      }
      final total = resp.contentLength > 0 ? resp.contentLength : asset.sizeBytes;
      var received = 0;
      final sink = tempFile.openWrite();
      try {
        await for (final chunk in resp) {
          if (isCancelled?.call() == true) {
            throw const UpdateDownloadCancelledException();
          }
          sink.add(chunk);
          received += chunk.length;
          onProgress?.call(received, total);
        }
        await sink.flush();
      } finally {
        await sink.close();
      }
      if (await destFile.exists()) {
        await destFile.delete();
      }
      return await tempFile.rename(destFile.path);
    } catch (_) {
      if (await tempFile.exists()) {
        try {
          await tempFile.delete();
        } catch (_) {}
      }
      rethrow;
    } finally {
      if (_injectedClient == null) {
        client.close(force: true);
      }
    }
  }
}

class UpdateDownloadCancelledException implements Exception {
  const UpdateDownloadCancelledException();

  @override
  String toString() => '已取消下载';
}
