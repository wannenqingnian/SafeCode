import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as crypto;
import 'package:uuid/uuid.dart';

import '../crypto/crypto_engine.dart';
import '../crypto/crypto_models.dart';
import '../vault/vault_models.dart';
import '../vault/vault_repository.dart';
import 'cloud_oauth_service.dart';
import 'sync_client.dart';

/// 并发写入冲突异常（服务端返回 HTTP 412 Precondition Failed，需要重新拉取合并再重试）
class CloudSyncPreconditionFailedException implements Exception {
  const CloudSyncPreconditionFailedException([
    this.message = '云端文件已被其他设备更新，正在重新合并',
  ]);
  final String message;

  @override
  String toString() => message;
}

enum CloudSyncFailureKind {
  needMasterPasswordForUpload,
  needMasterPasswordForDecrypt,
  wrongMasterPassword,
  previousCloudPasswordRequired,
  legacyV1Unreadable,
  corruptedRemote,
}

class CloudSyncDecryptException implements Exception {
  const CloudSyncDecryptException(this.kind, this.message);

  final CloudSyncFailureKind kind;
  final String message;

  @override
  String toString() => message;
}

/// 远端下载的密文对象
class RemoteEncryptedBlob {
  const RemoteEncryptedBlob({
    required this.bytes,
    this.etag,
  });

  final Uint8List bytes;
  final String? etag;
}

/// 单条同步记录（包含逻辑版本号、修改时间、删除墓碑与内容哈希，用于逐条三方合并）
class CloudSyncItemRecord {
  const CloudSyncItemRecord({
    required this.id,
    required this.vaultId,
    required this.type,
    required this.payload,
    required this.revision,
    required this.createdAt,
    required this.updatedAt,
    this.folderId,
    this.isFavorite = false,
    this.deletedAt,
  });

  final String id;
  final String vaultId;
  final VaultItemType type;
  final VaultItemPayload payload;
  final int revision;
  final DateTime createdAt;
  final DateTime updatedAt;
  final String? folderId;
  final bool isFavorite;
  final DateTime? deletedAt;

  factory CloudSyncItemRecord.fromVaultItem(VaultItem item) =>
      CloudSyncItemRecord(
        id: item.id,
        vaultId: item.vaultId,
        type: item.type,
        payload: item.payload,
        revision: item.revision,
        createdAt: item.createdAt.toUtc(),
        updatedAt: item.updatedAt.toUtc(),
        folderId: item.folderId,
        isFavorite: item.isFavorite,
        deletedAt: item.deletedAt?.toUtc(),
      );

  VaultItem toVaultItem({String? overrideVaultId}) => VaultItem(
        id: id,
        vaultId: overrideVaultId ?? vaultId,
        type: type,
        payload: payload,
        folderId: folderId,
        isFavorite: isFavorite,
        createdAt: createdAt.toUtc(),
        updatedAt: updatedAt.toUtc(),
        deletedAt: deletedAt?.toUtc(),
        revision: revision,
      );

  /// 确定性内容指纹（用于判断两端内容是否真正不同）
  String contentFingerprint() => jsonEncode({
        't': type.name,
        'f': folderId,
        'fav': isFavorite,
        'del': deletedAt?.toUtc().millisecondsSinceEpoch,
        'p': payload.toJson(),
      });

  Map<String, dynamic> toJson() => {
        'id': id,
        'vaultId': vaultId,
        'type': type.name,
        'payload': payload.toJson(),
        'revision': revision,
        'createdAt': createdAt.toUtc().toIso8601String(),
        'updatedAt': updatedAt.toUtc().toIso8601String(),
        'folderId': folderId,
        'isFavorite': isFavorite,
        'deletedAt': deletedAt?.toUtc().toIso8601String(),
      };

  factory CloudSyncItemRecord.fromJson(Map<String, dynamic> json) =>
      CloudSyncItemRecord(
        id: json['id'] as String,
        vaultId: json['vaultId'] as String? ?? '',
        type: VaultItemType.values.firstWhere(
          (e) => e.name == (json['type'] as String? ?? 'websiteLogin'),
          orElse: () => VaultItemType.websiteLogin,
        ),
        payload: VaultItemPayload.fromJson(
          (json['payload'] as Map<String, dynamic>? ?? const {}),
        ),
        revision: json['revision'] as int? ?? 1,
        createdAt: DateTime.parse(json['createdAt'] as String).toUtc(),
        updatedAt: DateTime.parse(json['updatedAt'] as String).toUtc(),
        folderId: json['folderId'] as String?,
        isFavorite: json['isFavorite'] as bool? ?? false,
        deletedAt: json['deletedAt'] != null
            ? DateTime.parse(json['deletedAt'] as String).toUtc()
            : null,
      );
}

/// 解密后的云端同步快照（内部所有条目都已位于外层 AEAD 密文中）
class CloudSyncSnapshot {
  const CloudSyncSnapshot({
    required this.vaultRevision,
    required this.deviceId,
    required this.updatedAt,
    required this.items,
    this.purgedItemIds = const {},
  });

  final int vaultRevision;
  final String deviceId;
  final DateTime updatedAt;
  final List<CloudSyncItemRecord> items;
  final Set<String> purgedItemIds;

  Map<String, dynamic> toJson() => {
        'version': 1,
        'vaultRevision': vaultRevision,
        'deviceId': deviceId,
        'updatedAt': updatedAt.toUtc().toIso8601String(),
        'items': items.map((e) => e.toJson()).toList(),
        'purgedItemIds': purgedItemIds.toList()..sort(),
      };

  factory CloudSyncSnapshot.fromJson(Map<String, dynamic> json) =>
      CloudSyncSnapshot(
        vaultRevision: json['vaultRevision'] as int? ?? 0,
        deviceId: json['deviceId'] as String? ?? '',
        updatedAt: DateTime.tryParse(json['updatedAt'] as String? ?? '')
                ?.toUtc() ??
            DateTime.fromMillisecondsSinceEpoch(0, isUtc: true),
        items: (json['items'] as List<dynamic>? ?? const [])
            .whereType<Map<String, dynamic>>()
            .map(CloudSyncItemRecord.fromJson)
            .toList(),
        purgedItemIds: (json['purgedItemIds'] as List<dynamic>? ?? const []).cast<String>().toSet(),
      );
}

/// 逐条三方合并结果
class CloudSyncMergeResult {
  const CloudSyncMergeResult({
    required this.mergedItems,
    required this.itemsToSaveLocally,
    required this.pulledNew,
    required this.pulledUpdated,
    required this.pushedCount,
    required this.conflictCopiesCreated,
    required this.rollbackGuarded,
    required this.nextVaultRevision,
    required this.needsRemoteUpload,
    required this.purgedItemIds,
  });

  final List<CloudSyncItemRecord> mergedItems;
  final List<CloudSyncItemRecord> itemsToSaveLocally;
  final int pulledNew;
  final int pulledUpdated;
  final int pushedCount;
  final int conflictCopiesCreated;
  final bool rollbackGuarded;
  final int nextVaultRevision;
  final bool needsRemoteUpload;
  final Set<String> purgedItemIds;
}

/// 多设备防覆盖逐条合并器：
/// 1. 绝不整库覆盖：始终逐条比较 (revision, updatedAt, contentFingerprint)。
/// 2. 旧设备离线后上线，其条目 revision/updatedAt 更旧，不会覆盖云端较新版本。
/// 3. 双端在 lastSyncAt 之后均修改了同一条目（真正并发冲突）：保留较新版本，
///    同时合并两边密码历史，并将另一版本自动另存为「(同步冲突副本)」，保证零数据丢失。
/// 4. 若远端 vaultRevision 低于本地历史高水位，自动触发防回滚保护并向前合并。
class CloudSyncMerger {
  static const _uuid = Uuid();

  static CloudSyncMergeResult merge({
    required List<CloudSyncItemRecord> localItems,
    required CloudSyncSnapshot? remoteSnapshot,
    required int localHighestRevision,
    required DateTime? lastSyncAt,
    Set<String> localPurgedItemIds = const {},
  }) {
    final localMap = {for (final i in localItems) i.id: i};
    final remoteMap = {
      for (final i in (remoteSnapshot?.items ?? const <CloudSyncItemRecord>[]))
        i.id: i,
    };

    final allIds = {...localMap.keys, ...remoteMap.keys};
    final remotePurgedItemIds = remoteSnapshot?.purgedItemIds ?? const <String>{};
    final purgedItemIds = {...localPurgedItemIds, ...remotePurgedItemIds};
    final merged = <CloudSyncItemRecord>[];
    final toSaveLocally = <CloudSyncItemRecord>[];

    var pulledNew = 0;
    var pulledUpdated = 0;
    var pushedCount = 0;
    var conflictCopies = 0;
    var needsUpload = remoteSnapshot == null ||
        !remotePurgedItemIds.containsAll(localPurgedItemIds) ||
        remoteMap.keys.any(purgedItemIds.contains);

    final remoteRev = remoteSnapshot?.vaultRevision ?? 0;
    final rollbackGuarded =
        remoteSnapshot != null && remoteRev < localHighestRevision;
    if (rollbackGuarded) {
      needsUpload = true;
    }

    for (final id in allIds) {
      if (purgedItemIds.contains(id)) continue;
      final local = localMap[id];
      final remote = remoteMap[id];

      if (local == null && remote != null) {
        merged.add(remote);
        toSaveLocally.add(remote);
        pulledNew++;
        continue;
      }

      if (local != null && remote == null) {
        merged.add(local);
        pushedCount++;
        needsUpload = true;
        continue;
      }

      // 两端均存在
      final l = local!;
      final r = remote!;
      if (l.contentFingerprint() == r.contentFingerprint()) {
        final canonical = l.revision >= r.revision ? l : r;
        merged.add(canonical);
        continue;
      }

      final syncWatermark = lastSyncAt?.toUtc();
      final bothModifiedOffline = syncWatermark != null &&
          l.updatedAt.isAfter(syncWatermark) &&
          r.updatedAt.isAfter(syncWatermark);

      if (bothModifiedOffline) {
        // 真正的双端并发冲突：较新者胜出，合并密码历史，较旧者保留冲突副本防丢数据
        final localWins = _isLocalNewer(l, r);
        final winner = localWins ? l : r;
        final loser = localWins ? r : l;

        final mergedHistory = _mergePasswordHistory(
          winner.payload.passwordHistory,
          loser.payload.passwordHistory,
          loser.payload.password,
          loser.updatedAt,
        );
        final resolvedWinner = CloudSyncItemRecord(
          id: winner.id,
          vaultId: winner.vaultId,
          type: winner.type,
          payload: winner.payload.copyWith(passwordHistory: mergedHistory),
          revision: max(l.revision, r.revision) + 1,
          createdAt: winner.createdAt,
          updatedAt: winner.updatedAt,
          folderId: winner.folderId,
          isFavorite: winner.isFavorite,
          deletedAt: winner.deletedAt,
        );

        final conflictCopy = CloudSyncItemRecord(
          id: _uuid.v4(),
          vaultId: loser.vaultId,
          type: loser.type,
          payload: loser.payload.copyWith(
            title: '${loser.payload.title} (同步冲突副本)',
          ),
          revision: 1,
          createdAt: DateTime.now().toUtc(),
          updatedAt: DateTime.now().toUtc(),
          folderId: loser.folderId,
          isFavorite: false,
          deletedAt: null,
        );

        merged.add(resolvedWinner);
        merged.add(conflictCopy);
        toSaveLocally.add(resolvedWinner);
        toSaveLocally.add(conflictCopy);
        conflictCopies++;
        pushedCount++;
        needsUpload = true;
      } else {
        // 单端更新或旧设备补同步：严格取较新版本（revision 更高优先，同 revision 取较新 updatedAt）
        if (_isLocalNewer(l, r)) {
          merged.add(l);
          pushedCount++;
          needsUpload = true;
        } else {
          merged.add(r);
          toSaveLocally.add(r);
          pulledUpdated++;
        }
      }
    }

    final baseRev = max(localHighestRevision, remoteRev);
    final nextRev = needsUpload ? baseRev + 1 : baseRev;

    return CloudSyncMergeResult(
      mergedItems: merged,
      itemsToSaveLocally: toSaveLocally,
      pulledNew: pulledNew,
      pulledUpdated: pulledUpdated,
      pushedCount: pushedCount,
      conflictCopiesCreated: conflictCopies,
      rollbackGuarded: rollbackGuarded,
      nextVaultRevision: nextRev,
      needsRemoteUpload: needsUpload,
      purgedItemIds: purgedItemIds,
    );
  }

  static bool _isLocalNewer(CloudSyncItemRecord l, CloudSyncItemRecord r) {
    if (l.revision != r.revision) return l.revision > r.revision;
    return !l.updatedAt.isBefore(r.updatedAt);
  }

  static List<PasswordHistoryEntry> _mergePasswordHistory(
    List<PasswordHistoryEntry> a,
    List<PasswordHistoryEntry> b,
    String loserCurrentPwd,
    DateTime loserUpdatedAt,
  ) {
    final seen = <String>{};
    final combined = <PasswordHistoryEntry>[];
    void addEntry(PasswordHistoryEntry e) {
      if (e.password.isEmpty) return;
      final key = '${e.password}@${e.changedAt.toUtc().millisecondsSinceEpoch}';
      if (seen.add(key)) combined.add(e);
    }

    for (final e in a) {
      addEntry(e);
    }
    for (final e in b) {
      addEntry(e);
    }
    if (loserCurrentPwd.isNotEmpty) {
      addEntry(
        PasswordHistoryEntry(
          password: loserCurrentPwd,
          changedAt: loserUpdatedAt,
        ),
      );
    }
    combined.sort((x, y) => y.changedAt.compareTo(x.changedAt));
    return combined.take(30).toList();
  }
}

/// 统一云盘存储适配器接口（Google Drive / OneDrive / WebDAV）
abstract interface class CloudStorageAdapter {
  Future<void> testConnection();
  Future<RemoteEncryptedBlob?> download();
  Future<String?> upload(Uint8List bytes, {String? ifMatchEtag});
}

/// WebDAV 云盘适配器（支持坚果云、Nextcloud、群晖 NAS、OwnCloud、AList 等）
class WebDavStorageAdapter implements CloudStorageAdapter {
  WebDavStorageAdapter(this.config, {HttpClient? httpClient})
      : _injectedClient = httpClient;

  final SyncConfig config;
  final HttpClient? _injectedClient;

  static Uri resolveTargetUri(SyncConfig config) {
    final baseRaw = config.serverUrl.trim();
    final base = Uri.tryParse(baseRaw);
    if (base == null || base.host.isEmpty || base.userInfo.isNotEmpty ||
        base.hasQuery || base.hasFragment ||
        (base.scheme != 'https' && base.scheme != 'http')) {
      throw const FormatException('WebDAV 服务器地址格式无效');
    }
    final local = base.host == 'localhost' || base.host == '127.0.0.1' || base.host == '::1';
    if (base.scheme == 'http' && !local &&
        !(config.allowInsecureLanHttp && _isPrivateAddress(base.host))) {
      throw const FormatException('远程 WebDAV 必须使用 HTTPS（局域网 NAS 可开启允许内网 HTTP）');
    }

    final relative = config.remotePath.trim().isEmpty
        ? '/SafeCode/safecode_vault.scsync'
        : config.remotePath.trim();
    final path = Uri.tryParse(relative);
    if (path == null || path.hasScheme || path.hasAuthority ||
        path.hasQuery || path.hasFragment || path.pathSegments.contains('..')) {
      throw const FormatException('WebDAV 同步路径无效');
    }
    return base.replace(pathSegments: [
      ...base.pathSegments.where((segment) => segment.isNotEmpty),
      ...path.pathSegments.where((segment) => segment.isNotEmpty),
    ]);
  }

  static bool _isPrivateAddress(String host) {
    final ip = InternetAddress.tryParse(host);
    if (ip == null) return false;
    final bytes = ip.rawAddress;
    if (ip.type == InternetAddressType.IPv6) return (bytes[0] & 0xfe) == 0xfc;
    return bytes[0] == 10 || bytes[0] == 127 ||
        (bytes[0] == 192 && bytes[1] == 168) ||
        (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31);
  }

  String _basicAuthHeader() {
    final raw = '${config.username}:${config.password}';
    return 'Basic ${base64Encode(utf8.encode(raw))}';
  }

  HttpClient _openClient() =>
      _injectedClient ??
      (HttpClient()..connectionTimeout = const Duration(seconds: 15));

  @override
  Future<void> testConnection() async {
    final target = resolveTargetUri(config);
    final baseUri = Uri.parse(config.serverUrl.trim());
    final client = _openClient();
    try {
      final req = await client.openUrl('PROPFIND', baseUri);
      req.followRedirects = false;
      req.headers.set('Authorization', _basicAuthHeader());
      req.headers.set('Depth', '0');
      final resp = await req.close().timeout(const Duration(seconds: 60));
      await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024);
      if (resp.statusCode == 401 || resp.statusCode == 403) {
        throw HttpException('WebDAV 认证失败 (HTTP ${resp.statusCode})，请检查账号与应用密码');
      }
      if (resp.statusCode >= 400 && resp.statusCode != 405) {
        throw HttpException('WebDAV 连接失败: HTTP ${resp.statusCode} ($target)');
      }
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }

  @override
  Future<RemoteEncryptedBlob?> download() async {
    final target = resolveTargetUri(config);
    final client = _openClient();
    try {
      final req = await client.getUrl(target);
      req.followRedirects = false;
      req.headers.set('Authorization', _basicAuthHeader());
      final resp = await req.close().timeout(const Duration(seconds: 60));
      if (resp.statusCode == 404) {
        await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024);
        return null;
      }
      if (resp.statusCode == 401 || resp.statusCode == 403) {
        await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024);
        throw HttpException('WebDAV 认证失败 (HTTP ${resp.statusCode})');
      }
      if (resp.statusCode != 200) {
        await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024);
        throw HttpException('WebDAV 下载失败: HTTP ${resp.statusCode}');
      }
      final bytes = await _readAllBytes(resp);
      final etag = resp.headers.value(HttpHeaders.etagHeader);
      return RemoteEncryptedBlob(bytes: bytes, etag: etag);
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }

  @override
  Future<String?> upload(Uint8List bytes, {String? ifMatchEtag}) async {
    final target = resolveTargetUri(config);
    final client = _openClient();
    try {
      // 确保父目录存在（如 /SafeCode）
      final segments = target.pathSegments;
      if (segments.length >= 2) {
        final parentPath = '/${segments.sublist(0, segments.length - 1).join('/')}';
        final parentUri = target.replace(path: parentPath);
        try {
          final mkReq = await client.openUrl('MKCOL', parentUri);
          mkReq.followRedirects = false;
          mkReq.headers.set('Authorization', _basicAuthHeader());
          final mkResp = await mkReq.close().timeout(const Duration(seconds: 60));
          await _readAllBytes(mkResp, maxBytes: 2 * 1024 * 1024);
        } catch (_) {
          // 目录已存在或服务器不允许递归 MKCOL 时忽略
        }
      }

      final req = await client.putUrl(target);
      req.followRedirects = false;
      req.headers.set('Authorization', _basicAuthHeader());
      req.headers.contentType = ContentType.binary;
      if (ifMatchEtag != null && ifMatchEtag.isNotEmpty) {
        req.headers.set(HttpHeaders.ifMatchHeader, ifMatchEtag);
      }
      req.add(bytes);
      final resp = await req.close().timeout(const Duration(seconds: 60));
      await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024);

      if (resp.statusCode == 412) {
        throw const CloudSyncPreconditionFailedException();
      }
      if (resp.statusCode == 401 || resp.statusCode == 403) {
        throw HttpException('WebDAV 写入权限不足 (HTTP ${resp.statusCode})');
      }
      if (resp.statusCode < 200 || resp.statusCode >= 300) {
        throw HttpException('WebDAV 上传失败: HTTP ${resp.statusCode}');
      }
      return resp.headers.value(HttpHeaders.etagHeader);
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }
}

/// Google Drive REST API v3 适配器（使用隔离的 appDataFolder 存放加密库）
class GoogleDriveStorageAdapter implements CloudStorageAdapter {
  GoogleDriveStorageAdapter(this.config, {HttpClient? httpClient})
      : _injectedClient = httpClient;

  final SyncConfig config;
  final HttpClient? _injectedClient;

  String get _fileName {
    final segs = config.remotePath.split('/').where((s) => s.isNotEmpty).toList();
    return segs.isEmpty ? 'safecode_vault.scsync' : segs.last;
  }

  HttpClient _openClient() =>
      _injectedClient ??
      (HttpClient()..connectionTimeout = const Duration(seconds: 15));

  @override
  Future<void> testConnection() async {
    if (config.accessToken.trim().isEmpty) {
      throw const FormatException('请先填写 Google Drive OAuth 访问令牌');
    }
    final client = _openClient();
    try {
      final req = await client.getUrl(
        Uri.parse('https://www.googleapis.com/drive/v3/about?fields=user'),
      );
      req.headers.set('Authorization', 'Bearer ${config.accessToken.trim()}');
      final resp = await req.close().timeout(const Duration(seconds: 60));
      await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024);
      if (resp.statusCode != 200) {
        throw HttpException('Google Drive 连接失败: HTTP ${resp.statusCode}（请检查 OAuth 令牌是否有效）');
      }
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }

  static const advisoryVersionPrefix = 'drive-version:';

  Future<({String id, String? version})?> _findRemoteFile(HttpClient client) async {
    final query = Uri.encodeQueryComponent("name='$_fileName' and trashed=false");
    final uri = Uri.parse(
      'https://www.googleapis.com/drive/v3/files?spaces=appDataFolder&q=$query&fields=files(id,version)',
    );
    final req = await client.getUrl(uri);
    req.headers.set('Authorization', 'Bearer ${config.accessToken.trim()}');
    final resp = await req.close().timeout(const Duration(seconds: 60));
    final body = utf8.decode(await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024));
    if (resp.statusCode != 200) {
      throw HttpException('Google Drive 查询文件失败: HTTP ${resp.statusCode}');
    }
    final files = (jsonDecode(body)['files'] as List<dynamic>? ?? const []);
    if (files.isEmpty) return null;
    final first = files.first as Map<String, dynamic>;
    return (id: first['id'] as String, version: first['version']?.toString());
  }

  @override
  Future<RemoteEncryptedBlob?> download() async {
    final client = _openClient();
    try {
      final meta = await _findRemoteFile(client);
      if (meta == null) return null;
      final dlReq = await client.getUrl(
        Uri.parse(
          'https://www.googleapis.com/drive/v3/files/${meta.id}?alt=media',
        ),
      );
      dlReq.headers.set('Authorization', 'Bearer ${config.accessToken.trim()}');
      final dlResp = await dlReq.close().timeout(const Duration(seconds: 60));
      if (dlResp.statusCode != 200) {
        await _readAllBytes(dlResp, maxBytes: 2 * 1024 * 1024);
        throw HttpException('Google Drive 下载失败: HTTP ${dlResp.statusCode}');
      }
      final bytes = await _readAllBytes(dlResp);
      final etag = dlResp.headers.value(HttpHeaders.etagHeader);
      return RemoteEncryptedBlob(
        bytes: bytes,
        etag: etag ?? (meta.version == null ? null : '$advisoryVersionPrefix${meta.version}'),
      );
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }

  @override
  Future<String?> upload(Uint8List bytes, {String? ifMatchEtag}) async {
    final client = _openClient();
    try {
      final existing = await _findRemoteFile(client);
      final advisory = ifMatchEtag?.startsWith(advisoryVersionPrefix) ?? false;
      if (ifMatchEtag != null && (existing == null ||
          (advisory && '$advisoryVersionPrefix${existing.version}' != ifMatchEtag))) {
        throw const CloudSyncPreconditionFailedException();
      }

      if (existing != null) {
        final patchReq = await client.patchUrl(
          Uri.parse(
            'https://www.googleapis.com/upload/drive/v3/files/${existing.id}?uploadType=media',
          ),
        );
        patchReq.headers.set('Authorization', 'Bearer ${config.accessToken.trim()}');
        patchReq.headers.contentType = ContentType.binary;
        if (ifMatchEtag != null && !advisory) {
          patchReq.headers.set(HttpHeaders.ifMatchHeader, ifMatchEtag);
        }
        patchReq.add(bytes);
        final resp = await patchReq.close().timeout(const Duration(seconds: 60));
        final body = utf8.decode(await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024));
        if (resp.statusCode == 412 || resp.statusCode == 404) {
          throw const CloudSyncPreconditionFailedException();
        }
        if (resp.statusCode < 200 || resp.statusCode >= 300) {
          throw HttpException('Google Drive 更新失败: HTTP ${resp.statusCode}');
        }
        final decoded = jsonDecode(body) as Map<String, dynamic>;
        return decoded['version']?.toString();
      } else {
        const boundary = 'safecode_gdrive_boundary_v1';
        final metadata = jsonEncode({
          'name': _fileName,
          'parents': ['appDataFolder'],
        });
        final req = await client.postUrl(
          Uri.parse(
            'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart',
          ),
        );
        req.headers.set('Authorization', 'Bearer ${config.accessToken.trim()}');
        req.headers.set(
          HttpHeaders.contentTypeHeader,
          'multipart/related; boundary=$boundary',
        );
        req.write('--$boundary\r\n');
        req.write('Content-Type: application/json; charset=UTF-8\r\n\r\n');
        req.write('$metadata\r\n');
        req.write('--$boundary\r\n');
        req.write('Content-Type: application/octet-stream\r\n\r\n');
        req.add(bytes);
        req.write('\r\n--$boundary--\r\n');
        final resp = await req.close().timeout(const Duration(seconds: 60));
        final body = utf8.decode(await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024));
        if (resp.statusCode < 200 || resp.statusCode >= 300) {
          throw HttpException('Google Drive 上传失败: HTTP ${resp.statusCode}');
        }
        final decoded = jsonDecode(body) as Map<String, dynamic>;
        return decoded['version']?.toString();
      }
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }
}

/// OneDrive（微软云盘）Microsoft Graph API v1.0 适配器（支持 ETag If-Match 乐观锁）
class OneDriveStorageAdapter implements CloudStorageAdapter {
  OneDriveStorageAdapter(this.config, {HttpClient? httpClient})
      : _injectedClient = httpClient;

  final SyncConfig config;
  final HttpClient? _injectedClient;

  String get _cleanRelPath {
    final p = config.remotePath.trim();
    if (p.isEmpty) return '/SafeCode/safecode_vault.scsync';
    return p.startsWith('/') ? p : '/$p';
  }

  Uri get _itemMetaUri => Uri.parse(
        'https://graph.microsoft.com/v1.0/me/drive/special/approot:$_cleanRelPath',
      );

  Uri get _itemContentUri => Uri.parse(
        'https://graph.microsoft.com/v1.0/me/drive/special/approot:$_cleanRelPath:/content',
      );

  HttpClient _openClient() =>
      _injectedClient ??
      (HttpClient()..connectionTimeout = const Duration(seconds: 15));

  @override
  Future<void> testConnection() async {
    if (config.accessToken.trim().isEmpty) {
      throw const FormatException('请先填写 OneDrive OAuth 访问令牌');
    }
    final client = _openClient();
    try {
      final req = await client.getUrl(
        Uri.parse('https://graph.microsoft.com/v1.0/me/drive'),
      );
      req.headers.set('Authorization', 'Bearer ${config.accessToken.trim()}');
      final resp = await req.close().timeout(const Duration(seconds: 60));
      await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024);
      if (resp.statusCode != 200) {
        throw HttpException('OneDrive 连接失败: HTTP ${resp.statusCode}（请检查 OAuth 令牌）');
      }
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }

  @override
  Future<RemoteEncryptedBlob?> download() async {
    final client = _openClient();
    try {
      final metaReq = await client.getUrl(_itemMetaUri);
      metaReq.headers.set('Authorization', 'Bearer ${config.accessToken.trim()}');
      final metaResp = await metaReq.close().timeout(const Duration(seconds: 60));
      if (metaResp.statusCode == 404) {
        await _readAllBytes(metaResp, maxBytes: 2 * 1024 * 1024);
        return null;
      }
      final metaBody = utf8.decode(await _readAllBytes(metaResp, maxBytes: 2 * 1024 * 1024));
      if (metaResp.statusCode != 200) {
        throw HttpException('OneDrive 查询元数据失败: HTTP ${metaResp.statusCode}');
      }
      final metaJson = jsonDecode(metaBody) as Map<String, dynamic>;
      final etag = metaJson['eTag'] as String?;

      final dlReq = await client.getUrl(_itemContentUri);
      dlReq.headers.set('Authorization', 'Bearer ${config.accessToken.trim()}');
      final dlResp = await dlReq.close().timeout(const Duration(seconds: 60));
      if (dlResp.statusCode != 200) {
        await _readAllBytes(dlResp, maxBytes: 2 * 1024 * 1024);
        throw HttpException('OneDrive 下载失败: HTTP ${dlResp.statusCode}');
      }
      final bytes = await _readAllBytes(dlResp);
      return RemoteEncryptedBlob(bytes: bytes, etag: etag);
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }

  @override
  Future<String?> upload(Uint8List bytes, {String? ifMatchEtag}) async {
    final client = _openClient();
    try {
      final req = await client.putUrl(_itemContentUri);
      req.headers.set('Authorization', 'Bearer ${config.accessToken.trim()}');
      req.headers.contentType = ContentType.binary;
      if (ifMatchEtag != null && ifMatchEtag.isNotEmpty) {
        req.headers.set(HttpHeaders.ifMatchHeader, ifMatchEtag);
      }
      req.add(bytes);
      final resp = await req.close().timeout(const Duration(seconds: 60));
      final body = utf8.decode(await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024));
      if (resp.statusCode == 412) {
        throw const CloudSyncPreconditionFailedException();
      }
      if (resp.statusCode < 200 || resp.statusCode >= 300) {
        throw HttpException('OneDrive 上传失败: HTTP ${resp.statusCode}');
      }
      final decoded = jsonDecode(body) as Map<String, dynamic>;
      return decoded['eTag'] as String?;
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }
}

/// Dropbox API v2 适配器（支持 rev 乐观并发控制）
class DropboxStorageAdapter implements CloudStorageAdapter {
  DropboxStorageAdapter(this.config, {HttpClient? httpClient})
      : _injectedClient = httpClient;

  final SyncConfig config;
  final HttpClient? _injectedClient;

  String get _cleanRelPath {
    final p = config.remotePath.trim();
    if (p.isEmpty) return '/SafeCode/safecode_vault.scsync';
    return p.startsWith('/') ? p : '/$p';
  }

  HttpClient _openClient() =>
      _injectedClient ??
      (HttpClient()..connectionTimeout = const Duration(seconds: 15));

  @override
  Future<void> testConnection() async {
    if (config.accessToken.trim().isEmpty) {
      throw const FormatException('请先填写 Dropbox OAuth 访问令牌');
    }
    final client = _openClient();
    try {
      final req = await client.postUrl(
        Uri.parse('https://api.dropboxapi.com/2/users/get_current_account'),
      );
      req.headers.set('Authorization', 'Bearer ${config.accessToken.trim()}');
      final resp = await req.close().timeout(const Duration(seconds: 60));
      await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024);
      if (resp.statusCode != 200) {
        throw HttpException('Dropbox 连接失败: HTTP ${resp.statusCode}');
      }
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }

  @override
  Future<RemoteEncryptedBlob?> download() async {
    final client = _openClient();
    try {
      final req = await client.postUrl(
        Uri.parse('https://content.dropboxapi.com/2/files/download'),
      );
      req.headers.set('Authorization', 'Bearer ${config.accessToken.trim()}');
      req.headers.set('Dropbox-API-Arg', jsonEncode({'path': _cleanRelPath}));
      final resp = await req.close().timeout(const Duration(seconds: 60));
      if (resp.statusCode == 409) {
        await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024);
        return null;
      }
      if (resp.statusCode != 200) {
        await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024);
        throw HttpException('Dropbox 下载失败: HTTP ${resp.statusCode}');
      }
      final bytes = await _readAllBytes(resp);
      final apiResult = resp.headers.value('dropbox-api-result');
      String? rev;
      if (apiResult != null) {
        try {
          rev = (jsonDecode(apiResult) as Map<String, dynamic>)['rev'] as String?;
        } catch (_) {}
      }
      return RemoteEncryptedBlob(bytes: bytes, etag: rev);
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }

  @override
  Future<String?> upload(Uint8List bytes, {String? ifMatchEtag}) async {
    final client = _openClient();
    try {
      final mode = (ifMatchEtag != null && ifMatchEtag.isNotEmpty)
          ? {'.tag': 'update', 'update': ifMatchEtag}
          : 'overwrite';
      final req = await client.postUrl(
        Uri.parse('https://content.dropboxapi.com/2/files/upload'),
      );
      req.headers.set('Authorization', 'Bearer ${config.accessToken.trim()}');
      req.headers.contentType = ContentType.binary;
      req.headers.set(
        'Dropbox-API-Arg',
        jsonEncode({
          'path': _cleanRelPath,
          'mode': mode,
          'autorename': false,
          'mute': true,
        }),
      );
      req.add(bytes);
      final resp = await req.close().timeout(const Duration(seconds: 60));
      final body = utf8.decode(await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024));
      if (resp.statusCode == 409) {
        throw const CloudSyncPreconditionFailedException();
      }
      if (resp.statusCode < 200 || resp.statusCode >= 300) {
        throw HttpException('Dropbox 上传失败: HTTP ${resp.statusCode}');
      }
      final decoded = jsonDecode(body) as Map<String, dynamic>;
      return decoded['rev'] as String?;
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }
}

class CloudSyncReport {
  const CloudSyncReport({
    required this.pulledNew,
    required this.pulledUpdated,
    required this.pushedCount,
    required this.conflictCopiesCreated,
    required this.rollbackGuarded,
    required this.newVaultRevision,
    required this.syncedAt,
    this.upgradedFromLegacyV1 = false,
    this.legacyV1NeedsMasterPasswordUpgrade = false,
  });

  final int pulledNew;
  final int pulledUpdated;
  final int pushedCount;
  final int conflictCopiesCreated;
  final bool rollbackGuarded;
  final int newVaultRevision;
  final DateTime syncedAt;
  final bool upgradedFromLegacyV1;
  final bool legacyV1NeedsMasterPasswordUpgrade;
}

/// 端到端加密多云同步引擎（Pull -> Decrypt -> 逐条防覆盖合并 -> Encrypt -> ETag 并发安全上传）
class _DecodedCloudEnvelope {
  const _DecodedCloudEnvelope({
    required this.snapshot,
    this.v2SyncKey,
    this.v2KdfParams,
    this.v2WrappedSyncKey,
    this.isLegacyV1 = false,
  });

  final CloudSyncSnapshot snapshot;
  final Uint8List? v2SyncKey;
  final KdfParams? v2KdfParams;
  final String? v2WrappedSyncKey;
  final bool isLegacyV1;
}

class CloudSyncEngine {
  CloudSyncEngine({
    required this.repo,
    required this.cryptoEngine,
    this.adapterFactory,
    this.kdfParamsOverride,
    this.enforceMinKdfParams = true,
  });

  final VaultRepository repo;
  final CryptoEngine cryptoEngine;
  final CloudStorageAdapter Function(SyncConfig config)? adapterFactory;
  final KdfParams? kdfParamsOverride;
  final bool enforceMinKdfParams;
  final CloudOAuthService _oauthService = CloudOAuthService();
  bool _busy = false;

  static final Uint8List _syncAad =
      Uint8List.fromList(utf8.encode('safecode:cloud-sync:v1'));
  static final Uint8List _syncKeyWrapAad =
      Uint8List.fromList(utf8.encode('safecode:cloud-sync-key-wrap:v2'));

  CloudStorageAdapter createAdapter(SyncConfig config) {
    if (adapterFactory != null) return adapterFactory!(config);
    return switch (config.provider) {
      CloudSyncProvider.webdav => WebDavStorageAdapter(config),
      CloudSyncProvider.googleDrive => GoogleDriveStorageAdapter(config),
      CloudSyncProvider.oneDrive => OneDriveStorageAdapter(config),
      CloudSyncProvider.dropbox => DropboxStorageAdapter(config),
      CloudSyncProvider.none =>
        throw const FormatException('请先选择云同步服务（WebDAV / Google Drive / OneDrive / Dropbox）'),
    };
  }

  Future<void> testConnection(SyncConfig config) async {
    final fresh = await _oauthService.refreshIfNeeded(config);
    await createAdapter(fresh).testConnection();
  }

  Future<void> rotateMasterPassword(
    SyncConfig config, {
    required String? previousPassword,
    required String newPassword,
  }) async {
    if (_busy) throw StateError('正在进行云同步，请稍后再修改主密码');
    _busy = true;
    try {
      await _rotateMasterPassword(
        config, previousPassword: previousPassword, newPassword: newPassword,
      );
    } finally {
      _busy = false;
    }
  }

  Future<void> _rotateMasterPassword(
    SyncConfig config, {
    required String? previousPassword,
    required String newPassword,
  }) async {
    final activeConfig = await _oauthService.refreshIfNeeded(config);
    final adapter = createAdapter(activeConfig);
    final userKey = repo.exportCurrentUserKeyCopy();
    const needsPrevious = CloudSyncDecryptException(
      CloudSyncFailureKind.previousCloudPasswordRequired,
      '云端仍使用旧主密码。请输入旧的云端主密码，以便保留云端数据并切换到新主密码。',
    );
    try {
      final remote = await adapter.download();
      if (remote == null) {
        if (config.highestSeenRevision > 0) {
          throw StateError('找不到之前同步过的云端快照，请检查同步位置后重试');
        }
        return;
      }
      // A lost response can leave the remote updated while the local password is still old.
      try {
        final alreadyUpdated = await _decryptEnvelope(
          remote.bytes, userKey: userKey, masterPassword: newPassword,
        );
        final key = alreadyUpdated.v2SyncKey;
        if (key != null) cryptoEngine.zeroize(key);
        if (!alreadyUpdated.isLegacyV1) {
          if (alreadyUpdated.snapshot.vaultRevision < config.highestSeenRevision) {
            throw StateError('云端快照版本早于本机记录，请检查同步位置后重试');
          }
          return;
        }
      } on CloudSyncDecryptException catch (error) {
        if (error.kind != CloudSyncFailureKind.wrongMasterPassword) rethrow;
      }
      final etag = remote.etag;
      if (etag == null || etag.isEmpty || etag == '*' || etag.startsWith('W/') ||
          etag.startsWith(GoogleDriveStorageAdapter.advisoryVersionPrefix)) {
        throw StateError('云端服务未提供可用于安全更新的版本标记');
      }
      _DecodedCloudEnvelope decoded;
      try {
        decoded = await _decryptEnvelope(
          remote.bytes, userKey: userKey, masterPassword: previousPassword,
        );
      } on CloudSyncDecryptException catch (error) {
        if (error.kind == CloudSyncFailureKind.needMasterPasswordForDecrypt ||
            (previousPassword == null && error.kind == CloudSyncFailureKind.corruptedRemote) ||
            error.kind == CloudSyncFailureKind.wrongMasterPassword) {
          throw needsPrevious;
        }
        rethrow;
      }
      try {
        final old = decoded.snapshot;
        if (old.vaultRevision < config.highestSeenRevision) {
          throw StateError('云端快照版本早于本机记录，请检查同步位置后重试');
        }
        final next = CloudSyncSnapshot(
          vaultRevision: old.vaultRevision + 1,
          deviceId: config.deviceId.isEmpty ? old.deviceId : config.deviceId,
          updatedAt: DateTime.now().toUtc(),
          items: old.items,
          purgedItemIds: old.purgedItemIds,
        );
        await _encryptAndUpload(
          adapter, next, userKey: userKey, masterPassword: newPassword, ifMatchEtag: etag,
        );
      } finally {
        final key = decoded.v2SyncKey;
        if (key != null) cryptoEngine.zeroize(key);
      }
    } finally {
      cryptoEngine.zeroize(userKey);
    }
  }

  /// 执行一次完整的零知识双向防覆盖同步（遇到 HTTP 412 自动重新拉取合并重试，最多 3 次）
  /// 当 [forceOverwriteRemote] 为 true 时，跳过解密无法读取的旧云端文件，直接用本机数据以 V2 跨设备格式覆盖云端。
  Future<CloudSyncReport> syncNow(
    SyncConfig config, {
    String? masterPasswordOverride,
    String? previousCloudPassword,
    bool forceOverwriteRemote = false,
  }) async {
    if (_busy) throw StateError('正在进行云同步，请稍后重试');
    _busy = true;
    try {
      final pending = await repo.cloudPasswordRotationPending();
      final sessionPassword = repo.sessionMasterPassword;
      if (pending) {
        final current = sessionPassword ?? masterPasswordOverride;
        if (current == null || current.isEmpty) {
          throw const CloudSyncDecryptException(
            CloudSyncFailureKind.needMasterPasswordForUpload,
            '请先输入当前主密码，以更新恢复后的云端加密。',
          );
        }
        if (sessionPassword == null) await repo.verifyMasterPassword(current);
        if (!forceOverwriteRemote) {
          await _rotateMasterPassword(
            config, previousPassword: previousCloudPassword, newPassword: current,
          );
        }
        final report = await _syncNow(
          config, masterPasswordOverride: current, forceOverwriteRemote: forceOverwriteRemote,
        );
        await repo.finishCloudPasswordRotation();
        return report;
      }
      return await _syncNow(
        config, masterPasswordOverride: masterPasswordOverride,
        forceOverwriteRemote: forceOverwriteRemote,
      );
    } finally {
      _busy = false;
    }
  }

  Future<CloudSyncReport> _syncNow(
    SyncConfig config, {
    String? masterPasswordOverride,
    required bool forceOverwriteRemote,
  }) async {
    if (!repo.isUnlocked) {
      throw const FormatException('请先解锁保险库再执行云同步');
    }
    final activeConfig = await _oauthService.refreshIfNeeded(config);
    final adapter = createAdapter(activeConfig);
    final userKey = repo.exportCurrentUserKeyCopy();
    final masterPassword =
        masterPasswordOverride ?? repo.sessionMasterPassword;
    final hasMasterPassword =
        masterPassword != null && masterPassword.isNotEmpty;

    try {
      if (forceOverwriteRemote) {
        if (!hasMasterPassword) {
          throw const CloudSyncDecryptException(
            CloudSyncFailureKind.needMasterPasswordForUpload,
            '请先输入主密码，以便使用跨设备加密格式重新写入云端',
          );
        }
        final now = DateTime.now().toUtc();
        final localRecords = repo
            .listAllItems()
            .map(CloudSyncItemRecord.fromVaultItem)
            .toList();
        final nextRev = config.highestSeenRevision + 1;
        final nextSnapshot = CloudSyncSnapshot(
          vaultRevision: nextRev,
          deviceId: config.deviceId.isEmpty ? 'safecode' : config.deviceId,
          updatedAt: now,
          items: localRecords,
          purgedItemIds: await repo.listPurgedItemIds(),
        );
        await _encryptAndUpload(
          adapter, nextSnapshot, userKey: userKey, masterPassword: masterPassword,
        );
        return CloudSyncReport(
          pulledNew: 0,
          pulledUpdated: 0,
          pushedCount: localRecords.length,
          conflictCopiesCreated: 0,
          rollbackGuarded: false,
          newVaultRevision: nextRev,
          syncedAt: now,
          upgradedFromLegacyV1: true,
        );
      }

      for (var attempt = 0; attempt < 3; attempt++) {
        // 1. 先拉取云端密文（绝不盲目覆盖）
        final remoteBlob = await adapter.download();
        _DecodedCloudEnvelope? decodedRemote;
        try {
          if (remoteBlob != null && remoteBlob.bytes.isNotEmpty) {
            decodedRemote = await _decryptEnvelope(
              remoteBlob.bytes,
              userKey: userKey,
              masterPassword: masterPassword,
            );
          }

          // 2. 收集本地全部条目（含回收站墓碑）
          final localRecords = repo
              .listAllItems()
              .map(CloudSyncItemRecord.fromVaultItem)
              .toList();

          // 3. 逐条防覆盖三方合并
          final localPurged = await repo.listPurgedItemIds();
          final merge = CloudSyncMerger.merge(
            localItems: localRecords,
            remoteSnapshot: decodedRemote?.snapshot,
            localHighestRevision: config.highestSeenRevision,
            lastSyncAt: config.lastSyncAt,
            localPurgedItemIds: localPurged,
          );

          // 4. 若有需要上传的变更，或远端仍为旧版 V1 且当前持有主密码，则使用 ETag 乐观锁安全上传/升级为 V2
          final now = DateTime.now().toUtc();
          final needsV1Upgrade =
              (decodedRemote?.isLegacyV1 ?? false) && hasMasterPassword;
          final legacyNeedsPassword =
              (decodedRemote?.isLegacyV1 ?? false) && !hasMasterPassword;
          final shouldUpload = merge.needsRemoteUpload || needsV1Upgrade;
          final targetVaultRevision = needsV1Upgrade && !merge.needsRemoteUpload
              ? merge.nextVaultRevision + 1
              : merge.nextVaultRevision;

          // 杜绝无主密码时偷偷回退写入单设备 V1 格式导致其他设备无法同步
          final needsNewV2Wrap = decodedRemote == null || decodedRemote.isLegacyV1;
          if (shouldUpload && needsNewV2Wrap && !hasMasterPassword) {
            throw const CloudSyncDecryptException(
              CloudSyncFailureKind.needMasterPasswordForUpload,
              '为保证所有设备都能解密同步，首次上传或升级云端备份时请输入一次主密码',
            );
          }

          if (shouldUpload) {
            final nextSnapshot = CloudSyncSnapshot(
              vaultRevision: targetVaultRevision,
              deviceId: config.deviceId.isEmpty ? 'safecode' : config.deviceId,
              updatedAt: now,
              items: merge.mergedItems,
              purgedItemIds: merge.purgedItemIds,
            );
            try {
              await _encryptAndUpload(
                adapter, nextSnapshot,
                userKey: userKey,
                masterPassword: masterPassword,
                existingV2SyncKey: decodedRemote?.v2SyncKey,
                existingV2KdfParams: decodedRemote?.v2KdfParams,
                existingV2WrappedSyncKey: decodedRemote?.v2WrappedSyncKey,
                ifMatchEtag: remoteBlob?.etag,
              );
            } on CloudSyncPreconditionFailedException {
              if (attempt == 2) rethrow;
              continue; // 被其他设备抢先写入，立刻重新拉取合并
            }
          }

          // 5. 将云端拉取/合并后的新条目写入本地加密库
          final defaultVaultId = repo.defaultVault?.id ?? '';
          await repo.applyPurgedItems(merge.purgedItemIds.difference(localPurged));
          for (final rec in merge.itemsToSaveLocally) {
            final targetVaultId = repo.vaults.any((v) => v.id == rec.vaultId)
                ? rec.vaultId
                : defaultVaultId;
            await repo.upsertItem(rec.toVaultItem(overrideVaultId: targetVaultId));
          }

          if (decodedRemote?.v2SyncKey != null) {
            cryptoEngine.zeroize(decodedRemote!.v2SyncKey!);
          }

          return CloudSyncReport(
            pulledNew: merge.pulledNew,
            pulledUpdated: merge.pulledUpdated,
            pushedCount: merge.pushedCount,
            conflictCopiesCreated: merge.conflictCopiesCreated,
            rollbackGuarded: merge.rollbackGuarded,
            newVaultRevision: targetVaultRevision,
            syncedAt: now,
            upgradedFromLegacyV1: needsV1Upgrade,
            legacyV1NeedsMasterPasswordUpgrade: legacyNeedsPassword,
          );
        } finally {
          final key = decodedRemote?.v2SyncKey;
          if (key != null) cryptoEngine.zeroize(key);
        }
      }
      throw const CloudSyncPreconditionFailedException('多次并发写入冲突，请稍后重试');
    } finally {
      userKey.fillRange(0, userKey.length, 0);
    }
  }

  static const _maxSnapshotBytes = 256 * 1024 * 1024;

  Future<void> _encryptAndUpload(
    CloudStorageAdapter adapter,
    CloudSyncSnapshot snapshot, {
    required Uint8List userKey,
    required String? masterPassword,
    Uint8List? existingV2SyncKey,
    KdfParams? existingV2KdfParams,
    String? existingV2WrappedSyncKey,
    String? ifMatchEtag,
  }) async {
    final plain = Uint8List.fromList(utf8.encode(jsonEncode(snapshot.toJson())));
    Uint8List? newKey;
    try {
      var syncKey = existingV2SyncKey;
      var kdfParams = existingV2KdfParams;
      var wrappedSyncKey = existingV2WrappedSyncKey;
      if (syncKey == null) {
        if (masterPassword == null || masterPassword.isEmpty) {
          throw StateError('需要主密码来加密云端快照');
        }
        syncKey = newKey = cryptoEngine.generateRandomBytes(32);
        kdfParams = kdfParamsOverride ?? KdfParams(
          memoryKiB: KdfParams.minProductionMemoryKiB,
          iterations: KdfParams.minProductionIterations,
          parallelism: 1,
          salt: cryptoEngine.generateRandomBytes(32),
        );
        final material = await cryptoEngine.deriveMasterKeyMaterial(
          masterPassword: masterPassword, params: kdfParams,
          enforceMinParams: enforceMinKdfParams,
        );
        try {
          final wrapped = await cryptoEngine.wrapKey(
            targetKey: syncKey, wrappingKey: material.masterEncryptionKey, aad: _syncKeyWrapAad,
          );
          wrappedSyncKey = wrapped.toEncodedString();
        } finally {
          material.zeroize();
        }
      }
      final box = await cryptoEngine.encrypt(key: syncKey, plaintext: plain, aad: _syncAad);
      final upload = Uint8List.fromList(utf8.encode(jsonEncode({
        'magic': 'SAFECODE_SYNC_V2',
        'kdf': kdfParams!.toJson(),
        'wrappedSyncKey': wrappedSyncKey!,
        'box': box.toJson(),
      })));
      if (upload.length > _maxSnapshotBytes) {
        throw const FormatException('云端快照超过 256 MB');
      }
      await adapter.upload(upload, ifMatchEtag: ifMatchEtag);
      if (newKey != null && repo.isUnlocked) await repo.saveCachedCloudSyncKey(newKey);
    } finally {
      cryptoEngine.zeroize(plain);
      if (newKey != null) cryptoEngine.zeroize(newKey);
    }
  }

  Future<_DecodedCloudEnvelope> _decryptEnvelope(
    Uint8List rawBytes, {
    required Uint8List userKey,
    String? masterPassword,
  }) async {
    late final Map<String, dynamic> map;
    try {
      final decoded = jsonDecode(utf8.decode(rawBytes));
      if (decoded is! Map<String, dynamic>) {
        throw const FormatException('not a map');
      }
      map = decoded;
    } catch (_) {
      throw const CloudSyncDecryptException(
        CloudSyncFailureKind.corruptedRemote,
        '云端同步文件格式不兼容或已损坏，可点击下方「用当前设备覆盖云端」重新初始化',
      );
    }
    final magic = map['magic'] as String?;

    if (magic == 'SAFECODE_SYNC_V2') {
      final kdfParams = KdfParams.fromJson(map['kdf'] as Map<String, dynamic>);
      final wrappedSyncKeyStr = map['wrappedSyncKey'] as String;
      final box = EncryptedBox.fromJson(map['box'] as Map<String, dynamic>);

      Uint8List? syncKey;
      if (masterPassword != null && masterPassword.isNotEmpty) {
        final material = await cryptoEngine.deriveMasterKeyMaterial(
          masterPassword: masterPassword,
          params: kdfParams,
          enforceMinParams: enforceMinKdfParams,
        );
        try {
          syncKey = await cryptoEngine.unwrapKey(
            wrappedKey: EncryptedBox.fromEncodedString(wrappedSyncKeyStr),
            wrappingKey: material.masterEncryptionKey,
            aad: _syncKeyWrapAad,
          );
        } on SafeCodeCryptoException {
          throw const CloudSyncDecryptException(
            CloudSyncFailureKind.wrongMasterPassword,
            '云端数据解密失败：主密码与云端备份不一致，请确认输入了原设备的 SafeCode 主密码',
          );
        } finally {
          material.zeroize();
        }
      } else {
        syncKey = await repo.loadCachedCloudSyncKey();
        if (syncKey == null) {
          throw const CloudSyncDecryptException(
            CloudSyncFailureKind.needMasterPasswordForDecrypt,
            '首次在此设备解密云端数据时，请输入主密码',
          );
        }
      }

      try {
        final plain = await cryptoEngine.decrypt(
          key: syncKey,
          box: box,
          aad: _syncAad,
        );
        final snapJson = jsonDecode(utf8.decode(plain)) as Map<String, dynamic>;
        final snapshot = CloudSyncSnapshot.fromJson(snapJson);
        if (masterPassword != null && masterPassword.isNotEmpty && repo.isUnlocked) {
          await repo.saveCachedCloudSyncKey(syncKey);
        }
        return _DecodedCloudEnvelope(
          snapshot: snapshot,
          v2SyncKey: syncKey,
          v2KdfParams: kdfParams,
          v2WrappedSyncKey: wrappedSyncKeyStr,
        );
      } on SafeCodeCryptoException {
        cryptoEngine.zeroize(syncKey);
        if (masterPassword == null || masterPassword.isEmpty) {
          throw const CloudSyncDecryptException(
            CloudSyncFailureKind.needMasterPasswordForDecrypt,
            '缓存的云端密钥已失效，请输入云端当前使用的主密码',
          );
        }
        throw const CloudSyncDecryptException(
          CloudSyncFailureKind.corruptedRemote,
          '云端数据校验失败或已损坏，请检查密码或用当前设备覆盖重建云端备份',
        );
      } catch (e) {
        cryptoEngine.zeroize(syncKey);
        rethrow;
      }
    }

    if (magic != 'SAFECODE_SYNC_V1') {
      throw const CloudSyncDecryptException(
        CloudSyncFailureKind.corruptedRemote,
        '云端同步文件格式不兼容或已损坏，可点击下方「用当前设备覆盖云端」重新初始化',
      );
    }
    final box = EncryptedBox.fromJson(map['box'] as Map<String, dynamic>);
    final syncKey = await _deriveSyncKey(userKey);
    try {
      final plain = await cryptoEngine.decrypt(
        key: syncKey,
        box: box,
        aad: _syncAad,
      );
      final snapJson = jsonDecode(utf8.decode(plain)) as Map<String, dynamic>;
      return _DecodedCloudEnvelope(
        snapshot: CloudSyncSnapshot.fromJson(snapJson),
        isLegacyV1: true,
      );
    } on SafeCodeCryptoException {
      throw const CloudSyncDecryptException(
        CloudSyncFailureKind.legacyV1Unreadable,
        '云端文件由旧版单设备密钥加密，当前设备无法解密。如原设备仍在请先在原设备升级同步；否则可点击下方「用当前设备覆盖云端」重建跨设备同步文件',
      );
    } finally {
      syncKey.fillRange(0, syncKey.length, 0);
    }
  }

  Future<Uint8List> _deriveSyncKey(Uint8List userKey) async {
    final hkdf = crypto.Hkdf(
      hmac: crypto.Hmac.sha256(),
      outputLength: 32,
    );
    final derived = await hkdf.deriveKey(
      secretKey: crypto.SecretKey(userKey),
      nonce: utf8.encode('safecode:cloud-sync-salt:v1'),
      info: utf8.encode('safecode:cloud-sync-key:v1'),
    );
    return Uint8List.fromList(await derived.extractBytes());
  }
}

Future<Uint8List> _readAllBytes(
  HttpClientResponse resp, {
  int maxBytes = CloudSyncEngine._maxSnapshotBytes,
}) async {
  final deadline = Stopwatch()..start();
  if (resp.contentLength > maxBytes) {
    final subscription = resp.listen(null);
    await subscription.cancel();
    throw const FormatException('云端响应超过大小限制');
  }
  final builder = BytesBuilder(copy: false);
  await for (final chunk in resp.timeout(const Duration(seconds: 30))) {
    if (deadline.elapsed > const Duration(minutes: 10) ||
        chunk.length > maxBytes - builder.length) {
      throw const FormatException('云端快照超过下载限制');
    }
    builder.add(chunk);
  }
  return builder.takeBytes();
}
