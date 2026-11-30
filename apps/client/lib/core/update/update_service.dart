import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/dart.dart';

import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

class UpdateAsset {
  const UpdateAsset({
    required this.name,
    required this.downloadUrl,
    required this.sizeBytes,
    this.digest = '',
  });

  final String name;
  final String downloadUrl;
  final int sizeBytes;
  final String digest;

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

  static const String currentVersion = '0.1.18';
  static const projectUrl = 'https://github.com/wannenqingnian/SafeCode';
  static const String repoOwner = 'wannenqingnian';
  static const String repoName = 'SafeCode';
  static const String releasesPageUrl =
      'https://github.com/$repoOwner/$repoName/releases';
  static const String latestReleaseApiUrl =
      'https://api.github.com/repos/$repoOwner/$repoName/releases/latest';

  final HttpClient? _injectedClient;

  static const _maxAssetBytes = 512 * 1024 * 1024;
  static final _tagPattern = RegExp(r'^[vV]?[0-9]{1,8}(?:\.[0-9]{1,8}){2}$');
  static final _assetPattern = RegExp(
    r'^SafeCode-[a-zA-Z0-9][a-zA-Z0-9._-]{0,90}\.(?:apk|exe|zip|tar\.gz|dmg|appimage)$',
    caseSensitive: false,
  );
  static final _digestPattern = RegExp(r'^sha256:[a-fA-F0-9]{64}$');

  static bool _secureUri(Uri uri) => uri.scheme == 'https' &&
      uri.port == 443 && uri.userInfo.isEmpty && !uri.hasFragment;

  static bool _validAsset(UpdateAsset asset, {String? tag}) {
    final uri = Uri.tryParse(asset.downloadUrl);
    if (!_assetPattern.hasMatch(asset.name) || asset.name.contains('..') ||
        !_digestPattern.hasMatch(asset.digest) ||
        asset.sizeBytes < 1 || asset.sizeBytes > _maxAssetBytes || uri == null ||
        !_secureUri(uri) || uri.host != 'github.com' || uri.hasQuery) {
      return false;
    }
    final parts = uri.pathSegments;
    return parts.length == 6 && parts[0] == repoOwner && parts[1] == repoName &&
        parts[2] == 'releases' && parts[3] == 'download' &&
        _tagPattern.hasMatch(parts[4]) && (tag == null || parts[4] == tag) &&
        parts[5] == asset.name;
  }

  static Future<Uint8List> _boundedMetadata(HttpClientResponse response) async {
    final result = BytesBuilder(copy: false);
    final elapsed = Stopwatch()..start();
    await for (final chunk in response.timeout(const Duration(seconds: 12))) {
      if (chunk.length > 2 * 1024 * 1024 - result.length ||
          elapsed.elapsed > const Duration(seconds: 30)) {
        throw const FormatException('更新信息超过读取限制');
      }
      result.add(chunk);
    }
    return result.takeBytes();
  }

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
    final validTag = _tagPattern.hasMatch(tagName);
    final htmlUrl = validTag ? '$releasesPageUrl/tag/$tagName' : releasesPageUrl;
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
            sizeBytes: (a['size'] as int?) ?? 0,
            digest: a['digest'] as String? ?? '',
          ),
        )
        .where((a) => validTag && _validAsset(a, tag: tagName))
        .toList();

    final hasUpdate = validTag &&
        compareVersions(current, latestVersion) > 0;

    return UpdateCheckResult(
      currentVersion: current,
      latestVersion: validTag ? latestVersion : current,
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
      req.followRedirects = false;
      req.headers.set('User-Agent', 'SafeCode/$current');
      req.headers.set('Accept', 'application/vnd.github+json');
      final resp = await req.close().timeout(const Duration(seconds: 12));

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
      final decoded = jsonDecode(utf8.decode(await _boundedMetadata(resp)));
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

  static Future<String> _hashFileSha256(File file) async {
    final hash = const DartSha256().newHashSink();
    await for (final chunk in file.openRead()) {
      hash.add(chunk);
    }
    hash.close();
    return (await hash.hash())
        .bytes
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join();
  }

  /// 将新版本安装包直接下载到本地目录，并通过 [onProgress] 汇报 (已下载字节, 总字节)。
  /// 支持已校验安装包复用，以及网络中断后的 HTTP Range 断点续传。
  Future<File> downloadAsset(
    UpdateAsset asset, {
    void Function(int received, int total)? onProgress,
    bool Function()? isCancelled,
    Directory? targetDirOverride,
  }) async {
    if (!_validAsset(asset)) {
      throw const FormatException('安装包没有可信的下载地址、大小或 SHA-256 摘要');
    }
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
    final expectedDigest = asset.digest.toLowerCase();
    final digestKey = expectedDigest.substring('sha256:'.length, 'sha256:'.length + 16);
    final downloadDir = Directory(p.join(targetDir.path, 'SafeCode-update-$digestKey'));
    if (!await downloadDir.exists()) {
      await downloadDir.create(recursive: true);
    }
    final destFile = File(p.join(downloadDir.path, asset.name));
    final tempFile = File('${destFile.path}.downloading');
    final total = asset.sizeBytes;

    // 若已存在完整且通过 SHA-256 校验的安装包，直接复用，避免重复下载
    if (await destFile.exists()) {
      final existingLen = await destFile.length();
      if (existingLen == total) {
        final existingDigest = await _hashFileSha256(destFile);
        if ('sha256:$existingDigest' == expectedDigest) {
          onProgress?.call(total, total);
          return destFile;
        }
      }
      await destFile.delete();
    }

    var resumeOffset = 0;
    if (await tempFile.exists()) {
      final partialLen = await tempFile.length();
      if (partialLen > 0 && partialLen < total) {
        resumeOffset = partialLen;
      } else {
        await tempFile.delete();
      }
    }

    final client = _injectedClient ??
        (HttpClient()..connectionTimeout = const Duration(seconds: 20));
    try {
      var url = Uri.parse(asset.downloadUrl);
      final elapsed = Stopwatch()..start();
      HttpClientResponse resp;
      for (var redirects = 0;; redirects++) {
        final req = await client.getUrl(url);
        req.followRedirects = false;
        req.headers.set('User-Agent', 'SafeCode/$currentVersion');
        if (resumeOffset > 0) {
          req.headers.set(HttpHeaders.rangeHeader, 'bytes=$resumeOffset-');
        }
        resp = await req.close().timeout(const Duration(seconds: 30));
        if (!resp.isRedirect) break;
        final location = resp.headers.value(HttpHeaders.locationHeader);
        final next = location == null ? null : url.resolve(location);
        final subscription = resp.listen(null);
        await subscription.cancel();
        if (redirects >= 3 || next == null || !_secureUri(next) ||
            (next.host != 'release-assets.githubusercontent.com' &&
             next.host != 'objects.githubusercontent.com')) {
          throw const FormatException('安装包下载重定向来源无效');
        }
        url = next;
      }

      final isPartial = resumeOffset > 0 && resp.statusCode == 206;
      if (isPartial) {
        final expectedRemaining = total - resumeOffset;
        final contentRange = resp.headers.value(HttpHeaders.contentRangeHeader);
        final expectedPrefix = 'bytes $resumeOffset-${total - 1}/$total';
        if ((contentRange != null && contentRange.trim() != expectedPrefix) ||
            (resp.contentLength >= 0 && resp.contentLength != expectedRemaining)) {
          final subscription = resp.listen(null);
          await subscription.cancel();
          throw const FormatException('安装包续传响应范围无效');
        }
      } else if (resp.statusCode == 200) {
        if (resp.contentLength >= 0 && resp.contentLength != total) {
          final subscription = resp.listen(null);
          await subscription.cancel();
          throw const FormatException('安装包服务器响应或文件大小无效');
        }
        resumeOffset = 0;
      } else {
        final subscription = resp.listen(null);
        await subscription.cancel();
        throw const FormatException('安装包服务器响应或文件大小无效');
      }

      var received = resumeOffset;
      if (received > 0) {
        onProgress?.call(received, total);
      }
      final file = await tempFile.open(
        mode: isPartial ? FileMode.append : FileMode.write,
      );
      try {
        await for (final chunk in resp.timeout(const Duration(seconds: 30))) {
          if (isCancelled?.call() == true) {
            throw const UpdateDownloadCancelledException();
          }
          if (chunk.length > total - received ||
              elapsed.elapsed > const Duration(minutes: 20)) {
            throw const FormatException('安装包超过下载限制');
          }
          await file.writeFrom(chunk);
          received += chunk.length;
          onProgress?.call(received, total);
        }
      } finally {
        await file.close();
      }
      if (received != total) {
        throw HttpException('安装包下载未完成 ($received/$total)');
      }
      final digest = await _hashFileSha256(tempFile);
      if ('sha256:$digest' != expectedDigest) {
        throw const FormatException('安装包 SHA-256 校验失败');
      }
      if (await destFile.exists()) {
        await destFile.delete();
      }
      return await tempFile.rename(destFile.path);
    } catch (e) {
      // 安全校验失败或用户主动取消时清理临时文件；网络抖动/超时保留部分文件以便断点续传
      if (e is FormatException || e is UpdateDownloadCancelledException) {
        if (await tempFile.exists()) await tempFile.delete();
        if (await downloadDir.exists() && await downloadDir.list().isEmpty) {
          await downloadDir.delete();
        }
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
