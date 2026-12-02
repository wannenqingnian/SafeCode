import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:uuid/uuid.dart';

import '../crypto/crypto_engine.dart';
import '../crypto/crypto_models.dart';
import '../crypto/rust_argon2_ffi.dart';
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
  const RemoteEncryptedBlob({required this.bytes, this.etag});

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
  Map<String, Object?> contentSnapshot() => {
    't': type.name,
    'f': folderId,
    'fav': isFavorite,
    'del': deletedAt?.toUtc().millisecondsSinceEpoch,
    'p': payload.toJson(),
  };

  String contentFingerprint() => jsonEncode(contentSnapshot());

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

/// 同步快照中的保险库元数据记录
class CloudSyncVaultRecord {
  const CloudSyncVaultRecord({
    required this.id,
    required this.name,
    required this.isDefault,
    required this.createdAt,
    required this.updatedAt,
  });

  final String id;
  final String name;
  final bool isDefault;
  final DateTime createdAt;
  final DateTime updatedAt;

  factory CloudSyncVaultRecord.fromVaultSummary(VaultSummary v) =>
      CloudSyncVaultRecord(
        id: v.id,
        name: v.name,
        isDefault: v.isDefault,
        createdAt: v.createdAt.toUtc(),
        updatedAt: v.updatedAt.toUtc(),
      );

  Map<String, dynamic> toJson() => {
    'id': id,
    'name': name,
    'isDefault': isDefault,
    'createdAt': createdAt.toUtc().toIso8601String(),
    'updatedAt': updatedAt.toUtc().toIso8601String(),
  };

  factory CloudSyncVaultRecord.fromJson(Map<String, dynamic> json) =>
      CloudSyncVaultRecord(
        id: json['id'] as String,
        name: json['name'] as String? ?? '保险库',
        isDefault: json['isDefault'] as bool? ?? false,
        createdAt:
            DateTime.tryParse(json['createdAt'] as String? ?? '')?.toUtc() ??
            DateTime.fromMillisecondsSinceEpoch(0, isUtc: true),
        updatedAt:
            DateTime.tryParse(json['updatedAt'] as String? ?? '')?.toUtc() ??
            DateTime.fromMillisecondsSinceEpoch(0, isUtc: true),
      );
}

/// 同步快照中的文件夹记录
class CloudSyncFolderRecord {
  const CloudSyncFolderRecord({
    required this.id,
    required this.vaultId,
    required this.name,
    required this.createdAt,
    this.parentId,
  });

  final String id;
  final String vaultId;
  final String? parentId;
  final String name;
  final DateTime createdAt;

  factory CloudSyncFolderRecord.fromVaultFolder(VaultFolder f) =>
      CloudSyncFolderRecord(
        id: f.id,
        vaultId: f.vaultId,
        parentId: f.parentId,
        name: f.name,
        createdAt: f.createdAt.toUtc(),
      );

  Map<String, dynamic> toJson() => {
    'id': id,
    'vaultId': vaultId,
    'parentId': parentId,
    'name': name,
    'createdAt': createdAt.toUtc().toIso8601String(),
  };

  factory CloudSyncFolderRecord.fromJson(Map<String, dynamic> json) =>
      CloudSyncFolderRecord(
        id: json['id'] as String,
        vaultId: json['vaultId'] as String? ?? '',
        parentId: json['parentId'] as String?,
        name: json['name'] as String? ?? '未命名文件夹',
        createdAt:
            DateTime.tryParse(json['createdAt'] as String? ?? '')?.toUtc() ??
            DateTime.fromMillisecondsSinceEpoch(0, isUtc: true),
      );
}

/// 同步快照中的附件内容哈希引用（附件密文本体按 sha256Hex 独立去重存储）
class CloudSyncAttachmentRef {
  const CloudSyncAttachmentRef({
    required this.sha256Hex,
    required this.byteSize,
  });

  final String sha256Hex;
  final int byteSize;

  Map<String, dynamic> toJson() => {
    'sha256Hex': sha256Hex,
    'byteSize': byteSize,
  };

  factory CloudSyncAttachmentRef.fromJson(Map<String, dynamic> json) =>
      CloudSyncAttachmentRef(
        sha256Hex: (json['sha256Hex'] as String? ?? '').toLowerCase(),
        byteSize: json['byteSize'] as int? ?? 0,
      );
}

/// 解密后的云端同步快照（内部所有条目、保险库、文件夹与附件引用均位于外层 AEAD 密文中）
class CloudSyncSnapshot {
  const CloudSyncSnapshot({
    required this.vaultRevision,
    required this.deviceId,
    required this.updatedAt,
    required this.items,
    this.purgedItemIds = const {},
    this.vaults = const [],
    this.folders = const [],
    this.deletedVaultIds = const {},
    this.deletedFolderIds = const {},
    this.attachments = const {},
  });

  final int vaultRevision;
  final String deviceId;
  final DateTime updatedAt;
  final List<CloudSyncItemRecord> items;
  final Set<String> purgedItemIds;
  final List<CloudSyncVaultRecord> vaults;
  final List<CloudSyncFolderRecord> folders;
  final Set<String> deletedVaultIds;
  final Set<String> deletedFolderIds;
  final Map<String, CloudSyncAttachmentRef> attachments;

  Map<String, dynamic> toJson() => {
    'version': 2,
    'vaultRevision': vaultRevision,
    'deviceId': deviceId,
    'updatedAt': updatedAt.toUtc().toIso8601String(),
    'items': items.map((e) => e.toJson()).toList(),
    'purgedItemIds': purgedItemIds.toList()..sort(),
    'vaults': vaults.map((e) => e.toJson()).toList(),
    'folders': folders.map((e) => e.toJson()).toList(),
    'deletedVaultIds': deletedVaultIds.toList()..sort(),
    'deletedFolderIds': deletedFolderIds.toList()..sort(),
    'attachments': {
      for (final entry in attachments.entries) entry.key: entry.value.toJson(),
    },
  };

  factory CloudSyncSnapshot.fromJson(Map<String, dynamic> json) {
    final rawAttachments =
        json['attachments'] as Map<String, dynamic>? ?? const {};
    final parsedAttachments = <String, CloudSyncAttachmentRef>{};
    for (final entry in rawAttachments.entries) {
      if (entry.value is Map<String, dynamic>) {
        final ref = CloudSyncAttachmentRef.fromJson(
          entry.value as Map<String, dynamic>,
        );
        if (ref.sha256Hex.isNotEmpty) {
          parsedAttachments[entry.key] = ref;
        }
      }
    }
    return CloudSyncSnapshot(
      vaultRevision: json['vaultRevision'] as int? ?? 0,
      deviceId: json['deviceId'] as String? ?? '',
      updatedAt:
          DateTime.tryParse(json['updatedAt'] as String? ?? '')?.toUtc() ??
          DateTime.fromMillisecondsSinceEpoch(0, isUtc: true),
      items: (json['items'] as List<dynamic>? ?? const [])
          .whereType<Map<String, dynamic>>()
          .map(CloudSyncItemRecord.fromJson)
          .toList(),
      purgedItemIds: (json['purgedItemIds'] as List<dynamic>? ?? const [])
          .cast<String>()
          .toSet(),
      vaults: (json['vaults'] as List<dynamic>? ?? const [])
          .whereType<Map<String, dynamic>>()
          .map(CloudSyncVaultRecord.fromJson)
          .toList(),
      folders: (json['folders'] as List<dynamic>? ?? const [])
          .whereType<Map<String, dynamic>>()
          .map(CloudSyncFolderRecord.fromJson)
          .toList(),
      deletedVaultIds: (json['deletedVaultIds'] as List<dynamic>? ?? const [])
          .cast<String>()
          .toSet(),
      deletedFolderIds: (json['deletedFolderIds'] as List<dynamic>? ?? const [])
          .cast<String>()
          .toSet(),
      attachments: parsedAttachments,
    );
  }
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
    this.mergedVaults = const [],
    this.mergedFolders = const [],
    this.deletedVaultIds = const {},
    this.deletedFolderIds = const {},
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
  final List<CloudSyncVaultRecord> mergedVaults;
  final List<CloudSyncFolderRecord> mergedFolders;
  final Set<String> deletedVaultIds;
  final Set<String> deletedFolderIds;
}

enum _CloudItemAction {
  localOnly,
  remoteOnly,
  sameLocal,
  sameRemote,
  localWins,
  remoteWins,
  conflictLocal,
  conflictRemote,
  purged,
}

typedef _CloudStructure = ({
  String? localDefaultVaultId,
  String? remoteDefaultVaultId,
  List<CloudSyncVaultRecord> vaults,
  List<CloudSyncFolderRecord> folders,
  Set<String> deletedVaultIds,
  Set<String> deletedFolderIds,
  bool needsUpload,
});

typedef _CloudConflictPlan = ({
  Map<int, List<PasswordHistoryEntry>> histories,
  String titleSuffix,
  int revision,
  bool isFavorite,
  bool clearsDeletion,
});

/// 多设备防覆盖逐条合并器。比较条目的版本、更新时间和内容。
/// 并发修改时保留冲突副本，远端版本倒退时向前合并。
class CloudSyncMerger {
  static const _uuid = Uuid();

  static CloudSyncMergeResult merge({
    required List<CloudSyncItemRecord> localItems,
    required CloudSyncSnapshot? remoteSnapshot,
    required int localHighestRevision,
    required DateTime? lastSyncAt,
    Set<String> localPurgedItemIds = const {},
    List<CloudSyncVaultRecord> localVaults = const [],
    List<CloudSyncFolderRecord> localFolders = const [],
    Set<String> localDeletedVaultIds = const {},
    Set<String> localDeletedFolderIds = const {},
    bool useRust = const bool.fromEnvironment('SAFECODE_RUST_BETA'),
  }) {
    final structure = useRust
        ? _planRustStructure(
            localVaults,
            localFolders,
            localDeletedVaultIds,
            localDeletedFolderIds,
            remoteSnapshot,
          )
        : _planDartStructure(
            localVaults,
            localFolders,
            localDeletedVaultIds,
            localDeletedFolderIds,
            remoteSnapshot,
          );
    final deletedVaultIds = structure.deletedVaultIds;
    final deletedFolderIds = structure.deletedFolderIds;

    String remapRemoteVaultId(String vaultId) =>
        vaultId == structure.remoteDefaultVaultId
        ? structure.localDefaultVaultId ?? vaultId
        : vaultId;

    final localMap = {for (final i in localItems) i.id: i};
    final remoteMap = {
      for (final i in (remoteSnapshot?.items ?? const <CloudSyncItemRecord>[]))
        i.id: CloudSyncItemRecord(
          id: i.id,
          vaultId: remapRemoteVaultId(i.vaultId),
          type: i.type,
          payload: i.payload,
          revision: i.revision,
          createdAt: i.createdAt,
          updatedAt: i.updatedAt,
          folderId: deletedFolderIds.contains(i.folderId) ? null : i.folderId,
          isFavorite: i.isFavorite,
          deletedAt: i.deletedAt,
        ),
    };

    final allIds = {...localMap.keys, ...remoteMap.keys};
    final remotePurgedItemIds =
        remoteSnapshot?.purgedItemIds ?? const <String>{};
    final purgedItemIds = {...localPurgedItemIds, ...remotePurgedItemIds};
    final merged = <CloudSyncItemRecord>[];
    final toSaveLocally = <CloudSyncItemRecord>[];

    var pulledNew = 0;
    var pulledUpdated = 0;
    var pushedCount = 0;
    var conflictCopies = 0;
    var needsUpload =
        remoteSnapshot == null ||
        structure.needsUpload ||
        !remotePurgedItemIds.containsAll(localPurgedItemIds) ||
        (!useRust && remoteMap.keys.any(purgedItemIds.contains));

    final remoteRev = remoteSnapshot?.vaultRevision ?? 0;
    final rollbackGuarded =
        remoteSnapshot != null && remoteRev < localHighestRevision;
    if (rollbackGuarded) {
      needsUpload = true;
    }

    final orderedIds = allIds.toList();
    final native = useRust
        ? _planRustItems(
            orderedIds,
            localMap,
            remoteMap,
            purgedItemIds,
            lastSyncAt,
            localHighestRevision,
            remoteSnapshot?.vaultRevision,
            needsUpload,
          )
        : null;
    final nativeDecisions = (native?['decisions'] as List?)
        ?.cast<Map<String, dynamic>>();
    final conflicts = nativeDecisions == null
        ? null
        : _planRustConflicts(orderedIds, localMap, remoteMap, nativeDecisions);

    for (var index = 0; index < orderedIds.length; index++) {
      final id = orderedIds[index];
      final local = localMap[id];
      final remote = remoteMap[id];
      final decision = nativeDecisions?[index];
      if (decision == null && purgedItemIds.contains(id)) continue;
      final action = decision == null
          ? _dartItemAction(local, remote, lastSyncAt)
          : _CloudItemAction.values[decision['action'] as int];
      if (action == _CloudItemAction.purged) continue;

      if (action == _CloudItemAction.remoteOnly ||
          action == _CloudItemAction.remoteWins) {
        merged.add(remote!);
        toSaveLocally.add(remote);
        if (action == _CloudItemAction.remoteWins) {
          pulledUpdated++;
          continue;
        }
        pulledNew++;
        continue;
      }

      if (action == _CloudItemAction.localOnly ||
          action == _CloudItemAction.localWins) {
        merged.add(local!);
        pushedCount++;
        needsUpload = true;
        continue;
      }

      if (action == _CloudItemAction.sameLocal ||
          action == _CloudItemAction.sameRemote) {
        merged.add(action == _CloudItemAction.sameLocal ? local! : remote!);
        continue;
      }

      // 两端均在上次同步后修改，保留赢家与冲突副本。
      final l = local!;
      final r = remote!;
      final localWins = action == _CloudItemAction.conflictLocal;
      final winner = localWins ? l : r;
      final loser = localWins ? r : l;

      final mergedHistory = conflicts == null
          ? _mergePasswordHistory(
              winner.payload.passwordHistory,
              loser.payload.passwordHistory,
              loser.payload.password,
              loser.updatedAt,
            )
          : conflicts.histories[index]!;
      final resolvedWinner = CloudSyncItemRecord(
        id: winner.id,
        vaultId: winner.vaultId,
        type: winner.type,
        payload: winner.payload.copyWith(passwordHistory: mergedHistory),
        revision:
            (decision?['revision'] as int?) ??
            (max(l.revision, r.revision) + 1),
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
          title:
              '${loser.payload.title}${conflicts?.titleSuffix ?? ' (同步冲突副本)'}',
        ),
        revision: conflicts?.revision ?? 1,
        createdAt: DateTime.now().toUtc(),
        updatedAt: DateTime.now().toUtc(),
        folderId: loser.folderId,
        isFavorite: conflicts?.isFavorite ?? false,
        deletedAt: (conflicts?.clearsDeletion ?? true) ? null : loser.deletedAt,
      );

      merged.add(resolvedWinner);
      merged.add(conflictCopy);
      toSaveLocally.add(resolvedWinner);
      toSaveLocally.add(conflictCopy);
      conflictCopies++;
      pushedCount++;
      needsUpload = true;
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
      rollbackGuarded: native?['rollbackGuarded'] as bool? ?? rollbackGuarded,
      nextVaultRevision: native?['nextVaultRevision'] as int? ?? nextRev,
      needsRemoteUpload: native?['needsUpload'] as bool? ?? needsUpload,
      purgedItemIds: purgedItemIds,
      mergedVaults: structure.vaults,
      mergedFolders: structure.folders,
      deletedVaultIds: deletedVaultIds,
      deletedFolderIds: deletedFolderIds,
    );
  }

  static _CloudStructure _planRustStructure(
    List<CloudSyncVaultRecord> localVaults,
    List<CloudSyncFolderRecord> localFolders,
    Set<String> localDeletedVaultIds,
    Set<String> localDeletedFolderIds,
    CloudSyncSnapshot? snapshot,
  ) {
    final remoteVaults = snapshot?.vaults ?? const <CloudSyncVaultRecord>[];
    final remoteFolders = snapshot?.folders ?? const <CloudSyncFolderRecord>[];
    List<Object> vault(CloudSyncVaultRecord record) => [
      record.id,
      record.isDefault,
      record.updatedAt.microsecondsSinceEpoch,
    ];
    List<String> folder(CloudSyncFolderRecord record) => [
      record.id,
      record.vaultId,
    ];
    final result = RustVaultCrypto.open().planCloudSyncStructure({
      'vaults': [
        localVaults.map(vault).toList(),
        remoteVaults.map(vault).toList(),
      ],
      'folders': [
        localFolders.map(folder).toList(),
        remoteFolders.map(folder).toList(),
      ],
      'deletedVaultIds': [
        localDeletedVaultIds.toList(),
        snapshot?.deletedVaultIds.toList() ?? [],
      ],
      'deletedFolderIds': [
        localDeletedFolderIds.toList(),
        snapshot?.deletedFolderIds.toList() ?? [],
      ],
    });
    final remap = result['remap'] as List?;
    final sourceVaults = [...localVaults, ...remoteVaults];
    final sourceFolders = [...localFolders, ...remoteFolders];
    CloudSyncVaultRecord readVault(List row) {
      final original = sourceVaults[row[1] as int];
      final updated = sourceVaults[row[2] as int];
      return CloudSyncVaultRecord(
        id: row[0] as String,
        name: updated.name,
        isDefault: original.isDefault,
        createdAt: original.createdAt,
        updatedAt: updated.updatedAt,
      );
    }

    CloudSyncFolderRecord readFolder(List row) {
      final original = sourceFolders[row[0] as int];
      return CloudSyncFolderRecord(
        id: original.id,
        vaultId: row[1] as String,
        parentId: original.parentId,
        name: original.name,
        createdAt: original.createdAt,
      );
    }

    return (
      localDefaultVaultId: remap?[1] as String?,
      remoteDefaultVaultId: remap?[0] as String?,
      vaults: (result['vaults'] as List).cast<List>().map(readVault).toList(),
      folders: (result['folders'] as List)
          .cast<List>()
          .map(readFolder)
          .toList(),
      deletedVaultIds: (result['deletedVaultIds'] as List)
          .cast<String>()
          .toSet(),
      deletedFolderIds: (result['deletedFolderIds'] as List)
          .cast<String>()
          .toSet(),
      needsUpload: result['needsUpload'] as bool,
    );
  }

  static _CloudStructure _planDartStructure(
    List<CloudSyncVaultRecord> localVaults,
    List<CloudSyncFolderRecord> localFolders,
    Set<String> localDeletedVaultIds,
    Set<String> localDeletedFolderIds,
    CloudSyncSnapshot? remoteSnapshot,
  ) {
    final localDefaultVaultId = localVaults
        .where((v) => v.isDefault)
        .map((v) => v.id)
        .firstOrNull;
    final remoteDefaultVaultId = (remoteSnapshot?.vaults ?? const [])
        .where((v) => v.isDefault)
        .map((v) => v.id)
        .firstOrNull;

    String remapRemoteVaultId(String vaultId) {
      if (localDefaultVaultId != null &&
          remoteDefaultVaultId != null &&
          vaultId == remoteDefaultVaultId) {
        return localDefaultVaultId;
      }
      return vaultId;
    }

    final deletedVaultIds = {
      ...localDeletedVaultIds,
      ...(remoteSnapshot?.deletedVaultIds ?? const <String>{}),
    };
    final deletedFolderIds = {
      ...localDeletedFolderIds,
      ...(remoteSnapshot?.deletedFolderIds ?? const <String>{}),
    };

    // 合并保险库列表（远端默认库自动映射到本机默认库，非默认库按原 ID 完整保留）
    final mergedVaultMap = <String, CloudSyncVaultRecord>{};
    for (final v in localVaults) {
      if (!v.isDefault && deletedVaultIds.contains(v.id)) continue;
      mergedVaultMap[v.id] = v;
    }
    for (final rv
        in (remoteSnapshot?.vaults ?? const <CloudSyncVaultRecord>[])) {
      final mappedId = remapRemoteVaultId(rv.id);
      if (!rv.isDefault && deletedVaultIds.contains(mappedId)) continue;
      final existing = mergedVaultMap[mappedId];
      if (existing == null) {
        mergedVaultMap[mappedId] = CloudSyncVaultRecord(
          id: mappedId,
          name: rv.name,
          isDefault: rv.isDefault,
          createdAt: rv.createdAt,
          updatedAt: rv.updatedAt,
        );
      } else if (rv.updatedAt.isAfter(existing.updatedAt)) {
        mergedVaultMap[mappedId] = CloudSyncVaultRecord(
          id: existing.id,
          name: rv.name,
          isDefault: existing.isDefault,
          createdAt: existing.createdAt,
          updatedAt: rv.updatedAt,
        );
      }
    }
    final mergedVaults = mergedVaultMap.values.toList();

    // 合并文件夹树
    final mergedFolderMap = <String, CloudSyncFolderRecord>{};
    for (final f in localFolders) {
      if (deletedFolderIds.contains(f.id) ||
          deletedVaultIds.contains(f.vaultId)) {
        continue;
      }
      mergedFolderMap[f.id] = f;
    }
    for (final rf
        in (remoteSnapshot?.folders ?? const <CloudSyncFolderRecord>[])) {
      final mappedVaultId = remapRemoteVaultId(rf.vaultId);
      if (deletedFolderIds.contains(rf.id) ||
          deletedVaultIds.contains(mappedVaultId)) {
        continue;
      }
      mergedFolderMap.putIfAbsent(
        rf.id,
        () => CloudSyncFolderRecord(
          id: rf.id,
          vaultId: mappedVaultId,
          parentId: rf.parentId,
          name: rf.name,
          createdAt: rf.createdAt,
        ),
      );
    }
    final mergedFolders = mergedFolderMap.values.toList();

    final remoteVaultIds = (remoteSnapshot?.vaults ?? const [])
        .map((v) => remapRemoteVaultId(v.id))
        .toSet();
    final remoteFolderIds = (remoteSnapshot?.folders ?? const [])
        .map((f) => f.id)
        .toSet();
    final hasStructuralDiff =
        mergedVaultMap.keys.any((id) => !remoteVaultIds.contains(id)) ||
        mergedFolderMap.keys.any((id) => !remoteFolderIds.contains(id)) ||
        !(remoteSnapshot?.deletedVaultIds ?? const <String>{}).containsAll(
          localDeletedVaultIds,
        ) ||
        !(remoteSnapshot?.deletedFolderIds ?? const <String>{}).containsAll(
          localDeletedFolderIds,
        );
    return (
      localDefaultVaultId: localDefaultVaultId,
      remoteDefaultVaultId: remoteDefaultVaultId,
      vaults: mergedVaults,
      folders: mergedFolders,
      deletedVaultIds: deletedVaultIds,
      deletedFolderIds: deletedFolderIds,
      needsUpload: hasStructuralDiff,
    );
  }

  static Map<String, dynamic> _planRustItems(
    List<String> ids,
    Map<String, CloudSyncItemRecord> local,
    Map<String, CloudSyncItemRecord> remote,
    Set<String> purgedItemIds,
    DateTime? lastSyncAt,
    int localHighestRevision,
    int? remoteRevision,
    bool needsUpload,
  ) {
    List<int>? stamp(CloudSyncItemRecord? item) => item == null
        ? null
        : [item.revision, item.updatedAt.microsecondsSinceEpoch];
    List<Object?> candidate(
      String id,
      CloudSyncItemRecord? left,
      CloudSyncItemRecord? right,
    ) => [
      stamp(left),
      stamp(right),
      left?.contentSnapshot(),
      right?.contentSnapshot(),
      purgedItemIds.contains(id),
    ];
    return RustVaultCrypto.open().planCloudSyncItems({
      'candidates': [
        for (final id in ids) candidate(id, local[id], remote[id]),
      ],
      'lastSyncAt': lastSyncAt?.microsecondsSinceEpoch,
      'localHighestRevision': localHighestRevision,
      'remoteRevision': remoteRevision,
      'needsUpload': needsUpload,
    });
  }

  static _CloudItemAction _dartItemAction(
    CloudSyncItemRecord? local,
    CloudSyncItemRecord? remote,
    DateTime? lastSyncAt,
  ) {
    if (local == null) return _CloudItemAction.remoteOnly;
    if (remote == null) return _CloudItemAction.localOnly;
    if (local.contentFingerprint() == remote.contentFingerprint()) {
      return local.revision >= remote.revision
          ? _CloudItemAction.sameLocal
          : _CloudItemAction.sameRemote;
    }
    final localWins = _isLocalNewer(local, remote);
    if (lastSyncAt != null &&
        local.updatedAt.isAfter(lastSyncAt) &&
        remote.updatedAt.isAfter(lastSyncAt)) {
      return localWins
          ? _CloudItemAction.conflictLocal
          : _CloudItemAction.conflictRemote;
    }
    return localWins ? _CloudItemAction.localWins : _CloudItemAction.remoteWins;
  }

  static _CloudConflictPlan? _planRustConflicts(
    List<String> ids,
    Map<String, CloudSyncItemRecord> local,
    Map<String, CloudSyncItemRecord> remote,
    List<Map<String, dynamic>> decisions,
  ) {
    final histories = <int, List<PasswordHistoryEntry>>{};
    for (var i = 0; i < decisions.length; i++) {
      final action = _CloudItemAction.values[decisions[i]['action'] as int];
      if (action != _CloudItemAction.conflictLocal &&
          action != _CloudItemAction.conflictRemote) {
        continue;
      }
      final id = ids[i];
      final l = local[id]!;
      final r = remote[id]!;
      final winner = action == _CloudItemAction.conflictLocal ? l : r;
      final loser = action == _CloudItemAction.conflictLocal ? r : l;
      histories[i] = [
        ...winner.payload.passwordHistory,
        ...loser.payload.passwordHistory,
        PasswordHistoryEntry(
          password: loser.payload.password,
          changedAt: loser.updatedAt,
        ),
      ];
    }
    if (histories.isEmpty) return null;
    List<List<int?>> metadata(List<PasswordHistoryEntry> history) {
      final passwordIds = <String, int>{};
      return [
        for (final entry in history)
          [
            if (entry.password.isEmpty)
              null
            else
              passwordIds.putIfAbsent(entry.password, () => passwordIds.length),
            entry.changedAt.millisecondsSinceEpoch,
            entry.changedAt.microsecondsSinceEpoch,
          ],
      ];
    }

    final result = RustVaultCrypto.open().planCloudSyncConflicts(
      histories.values.map(metadata).toList(),
    );
    final orders = (result['histories'] as List).cast<List>();
    final selected = <int, List<PasswordHistoryEntry>>{};
    var index = 0;
    for (final entry in histories.entries) {
      selected[entry.key] = [
        for (final at in orders[index++].cast<int>()) entry.value[at],
      ];
    }
    return (
      histories: selected,
      titleSuffix: result['titleSuffix'] as String,
      revision: result['copyRevision'] as int,
      isFavorite: result['copyIsFavorite'] as bool,
      clearsDeletion: result['copyClearsDeletion'] as bool,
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
    final ordered = combined.indexed.toList()
      ..sort((x, y) {
        final timeOrder = y.$2.changedAt.compareTo(x.$2.changedAt);
        return timeOrder == 0 ? x.$1.compareTo(y.$1) : timeOrder;
      });
    return ordered.take(30).map((entry) => entry.$2).toList();
  }
}

/// 统一云盘存储适配器接口（Google Drive / OneDrive / WebDAV / Dropbox）
abstract interface class CloudStorageAdapter {
  Future<void> testConnection();
  Future<RemoteEncryptedBlob?> download();
  Future<String?> upload(Uint8List bytes, {String? ifMatchEtag});
}

/// 可选附件密文块存储接口（按内容 SHA-256 哈希去重独立存储，单文件上限 25 MB）
abstract interface class CloudAttachmentStorageAdapter {
  Future<Uint8List?> downloadAttachment(String sha256Hex);
  Future<void> uploadAttachment(String sha256Hex, Uint8List bytes);
}

/// WebDAV 云盘适配器（支持坚果云、Nextcloud、群晖 NAS、OwnCloud、AList 等）
class WebDavStorageAdapter
    implements CloudStorageAdapter, CloudAttachmentStorageAdapter {
  WebDavStorageAdapter(this.config, {HttpClient? httpClient})
    : _injectedClient = httpClient;

  final SyncConfig config;
  final HttpClient? _injectedClient;

  static Uri resolveTargetUri(SyncConfig config) {
    final baseRaw = config.serverUrl.trim();
    final base = Uri.tryParse(baseRaw);
    if (base == null ||
        base.host.isEmpty ||
        base.userInfo.isNotEmpty ||
        base.hasQuery ||
        base.hasFragment ||
        (base.scheme != 'https' && base.scheme != 'http')) {
      throw const FormatException('WebDAV 服务器地址格式无效');
    }
    final local =
        base.host == 'localhost' ||
        base.host == '127.0.0.1' ||
        base.host == '::1';
    if (base.scheme == 'http' &&
        !local &&
        !(config.allowInsecureLanHttp && _isPrivateAddress(base.host))) {
      throw const FormatException('远程 WebDAV 必须使用 HTTPS（局域网 NAS 可开启允许内网 HTTP）');
    }

    final relative = config.remotePath.trim().isEmpty
        ? '/SafeCode/safecode_vault.scsync'
        : config.remotePath.trim();
    final path = Uri.tryParse(relative);
    if (path == null ||
        path.hasScheme ||
        path.hasAuthority ||
        path.hasQuery ||
        path.hasFragment ||
        path.pathSegments.contains('..')) {
      throw const FormatException('WebDAV 同步路径无效');
    }
    return base.replace(
      pathSegments: [
        ...base.pathSegments.where((segment) => segment.isNotEmpty),
        ...path.pathSegments.where((segment) => segment.isNotEmpty),
      ],
    );
  }

  static bool _isPrivateAddress(String host) {
    final ip = InternetAddress.tryParse(host);
    if (ip == null) return false;
    final bytes = ip.rawAddress;
    if (ip.type == InternetAddressType.IPv6) return (bytes[0] & 0xfe) == 0xfc;
    return bytes[0] == 10 ||
        bytes[0] == 127 ||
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
        final parentPath =
            '/${segments.sublist(0, segments.length - 1).join('/')}';
        final parentUri = target.replace(path: parentPath);
        try {
          final mkReq = await client.openUrl('MKCOL', parentUri);
          mkReq.followRedirects = false;
          mkReq.headers.set('Authorization', _basicAuthHeader());
          final mkResp = await mkReq.close().timeout(
            const Duration(seconds: 60),
          );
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

  Uri _resolveAttachmentUri(String sha256Hex) {
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(sha256Hex)) {
      throw const FormatException('附件哈希标识无效');
    }
    final base = resolveTargetUri(config);
    final segments = base.pathSegments.where((s) => s.isNotEmpty).toList();
    final parentSegments = segments.length >= 2
        ? segments.sublist(0, segments.length - 1)
        : <String>[];
    return base.replace(
      pathSegments: [...parentSegments, 'attachments', '$sha256Hex.scatt'],
    );
  }

  @override
  Future<Uint8List?> downloadAttachment(String sha256Hex) async {
    final target = _resolveAttachmentUri(sha256Hex);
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
      if (resp.statusCode != 200) {
        await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024);
        throw HttpException('WebDAV 附件下载失败: HTTP ${resp.statusCode}');
      }
      return await _readAllBytes(resp, maxBytes: 40 * 1024 * 1024);
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }

  @override
  Future<void> uploadAttachment(String sha256Hex, Uint8List bytes) async {
    final target = _resolveAttachmentUri(sha256Hex);
    final client = _openClient();
    try {
      final segments = target.pathSegments;
      for (var i = 1; i < segments.length; i++) {
        final dirUri = target.replace(
          path: '/${segments.sublist(0, i).join('/')}',
        );
        try {
          final mkReq = await client.openUrl('MKCOL', dirUri);
          mkReq.followRedirects = false;
          mkReq.headers.set('Authorization', _basicAuthHeader());
          final mkResp = await mkReq.close().timeout(
            const Duration(seconds: 30),
          );
          await _readAllBytes(mkResp, maxBytes: 2 * 1024 * 1024);
        } catch (_) {}
      }
      final req = await client.putUrl(target);
      req.followRedirects = false;
      req.headers.set('Authorization', _basicAuthHeader());
      req.headers.contentType = ContentType.binary;
      req.add(bytes);
      final resp = await req.close().timeout(const Duration(seconds: 60));
      await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024);
      if (resp.statusCode < 200 || resp.statusCode >= 300) {
        throw HttpException('WebDAV 附件上传失败: HTTP ${resp.statusCode}');
      }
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
    final segs = config.remotePath
        .split('/')
        .where((s) => s.isNotEmpty)
        .toList();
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
        throw HttpException(
          'Google Drive 连接失败: HTTP ${resp.statusCode}（请检查 OAuth 令牌是否有效）',
        );
      }
    } finally {
      if (_injectedClient == null) client.close(force: true);
    }
  }

  static const advisoryVersionPrefix = 'drive-version:';

  Future<({String id, String? version})?> _findRemoteFile(
    HttpClient client,
  ) async {
    final query = Uri.encodeQueryComponent(
      "name='$_fileName' and trashed=false",
    );
    final uri = Uri.parse(
      'https://www.googleapis.com/drive/v3/files?spaces=appDataFolder&q=$query&fields=files(id,version)',
    );
    final req = await client.getUrl(uri);
    req.headers.set('Authorization', 'Bearer ${config.accessToken.trim()}');
    final resp = await req.close().timeout(const Duration(seconds: 60));
    final body = utf8.decode(
      await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024),
    );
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
        etag:
            etag ??
            (meta.version == null
                ? null
                : '$advisoryVersionPrefix${meta.version}'),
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
      if (ifMatchEtag != null &&
          (existing == null ||
              (advisory &&
                  '$advisoryVersionPrefix${existing.version}' !=
                      ifMatchEtag))) {
        throw const CloudSyncPreconditionFailedException();
      }

      if (existing != null) {
        final patchReq = await client.patchUrl(
          Uri.parse(
            'https://www.googleapis.com/upload/drive/v3/files/${existing.id}?uploadType=media',
          ),
        );
        patchReq.headers.set(
          'Authorization',
          'Bearer ${config.accessToken.trim()}',
        );
        patchReq.headers.contentType = ContentType.binary;
        if (ifMatchEtag != null && !advisory) {
          patchReq.headers.set(HttpHeaders.ifMatchHeader, ifMatchEtag);
        }
        patchReq.add(bytes);
        final resp = await patchReq.close().timeout(
          const Duration(seconds: 60),
        );
        final body = utf8.decode(
          await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024),
        );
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
        final body = utf8.decode(
          await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024),
        );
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
        throw HttpException(
          'OneDrive 连接失败: HTTP ${resp.statusCode}（请检查 OAuth 令牌）',
        );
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
      metaReq.headers.set(
        'Authorization',
        'Bearer ${config.accessToken.trim()}',
      );
      final metaResp = await metaReq.close().timeout(
        const Duration(seconds: 60),
      );
      if (metaResp.statusCode == 404) {
        await _readAllBytes(metaResp, maxBytes: 2 * 1024 * 1024);
        return null;
      }
      final metaBody = utf8.decode(
        await _readAllBytes(metaResp, maxBytes: 2 * 1024 * 1024),
      );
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
      final body = utf8.decode(
        await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024),
      );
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
          rev =
              (jsonDecode(apiResult) as Map<String, dynamic>)['rev'] as String?;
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
      final body = utf8.decode(
        await _readAllBytes(resp, maxBytes: 2 * 1024 * 1024),
      );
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
    this.attachmentsUploaded = 0,
    this.attachmentsDownloaded = 0,
    this.skippedLargeAttachments = 0,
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
  final int attachmentsUploaded;
  final int attachmentsDownloaded;
  final int skippedLargeAttachments;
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

  static final Uint8List _syncAad = Uint8List.fromList(
    utf8.encode('safecode:cloud-sync:v1'),
  );
  static final Uint8List _syncKeyWrapAad = Uint8List.fromList(
    utf8.encode('safecode:cloud-sync-key-wrap:v2'),
  );

  CloudStorageAdapter createAdapter(SyncConfig config) {
    if (adapterFactory != null) return adapterFactory!(config);
    return switch (config.provider) {
      CloudSyncProvider.webdav => WebDavStorageAdapter(config),
      CloudSyncProvider.googleDrive => GoogleDriveStorageAdapter(config),
      CloudSyncProvider.oneDrive => OneDriveStorageAdapter(config),
      CloudSyncProvider.dropbox => DropboxStorageAdapter(config),
      CloudSyncProvider.none => throw const FormatException(
        '请先选择云同步服务（WebDAV / Google Drive / OneDrive / Dropbox）',
      ),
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
        config,
        previousPassword: previousPassword,
        newPassword: newPassword,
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
          remote.bytes,
          userKey: userKey,
          masterPassword: newPassword,
        );
        final key = alreadyUpdated.v2SyncKey;
        if (key != null) cryptoEngine.zeroize(key);
        if (!alreadyUpdated.isLegacyV1) {
          if (alreadyUpdated.snapshot.vaultRevision <
              config.highestSeenRevision) {
            throw StateError('云端快照版本早于本机记录，请检查同步位置后重试');
          }
          return;
        }
      } on CloudSyncDecryptException catch (error) {
        if (error.kind != CloudSyncFailureKind.wrongMasterPassword) rethrow;
      }
      final etag = remote.etag;
      if (etag == null ||
          etag.isEmpty ||
          etag == '*' ||
          etag.startsWith('W/') ||
          etag.startsWith(GoogleDriveStorageAdapter.advisoryVersionPrefix)) {
        throw StateError('云端服务未提供可用于安全更新的版本标记');
      }
      _DecodedCloudEnvelope decoded;
      try {
        decoded = await _decryptEnvelope(
          remote.bytes,
          userKey: userKey,
          masterPassword: previousPassword,
        );
      } on CloudSyncDecryptException catch (error) {
        if (error.kind == CloudSyncFailureKind.needMasterPasswordForDecrypt ||
            (previousPassword == null &&
                error.kind == CloudSyncFailureKind.corruptedRemote) ||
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
          vaults: old.vaults,
          folders: old.folders,
          deletedVaultIds: old.deletedVaultIds,
          deletedFolderIds: old.deletedFolderIds,
          attachments: old.attachments,
        );
        await _encryptAndUpload(
          adapter,
          next,
          userKey: userKey,
          masterPassword: newPassword,
          ifMatchEtag: etag,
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
            config,
            previousPassword: previousCloudPassword,
            newPassword: current,
          );
        }
        final report = await _syncNow(
          config,
          masterPasswordOverride: current,
          forceOverwriteRemote: forceOverwriteRemote,
        );
        await repo.finishCloudPasswordRotation();
        return report;
      }
      return await _syncNow(
        config,
        masterPasswordOverride: masterPasswordOverride,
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
    final masterPassword = masterPasswordOverride ?? repo.sessionMasterPassword;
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
        final localVaults = repo.vaults
            .map(CloudSyncVaultRecord.fromVaultSummary)
            .toList();
        final localFolders = repo
            .listFolders()
            .map(CloudSyncFolderRecord.fromVaultFolder)
            .toList();
        final nextRev = config.highestSeenRevision + 1;
        final prepared = await _prepareV2Key(masterPassword: masterPassword);
        try {
          final attUpload = await _uploadMissingAttachments(
            adapter: adapter,
            syncKey: prepared.syncKey,
            items: localRecords,
            existingRefs: const {},
          );
          final nextSnapshot = CloudSyncSnapshot(
            vaultRevision: nextRev,
            deviceId: config.deviceId.isEmpty ? 'safecode' : config.deviceId,
            updatedAt: now,
            items: localRecords,
            purgedItemIds: await repo.listPurgedItemIds(),
            vaults: localVaults,
            folders: localFolders,
            deletedVaultIds: await repo.listDeletedVaultIds(),
            deletedFolderIds: await repo.listDeletedFolderIds(),
            attachments: attUpload.refs,
          );
          await _encryptAndUpload(
            adapter,
            nextSnapshot,
            userKey: userKey,
            masterPassword: masterPassword,
            existingV2SyncKey: prepared.syncKey,
            existingV2KdfParams: prepared.kdfParams,
            existingV2WrappedSyncKey: prepared.wrappedSyncKey,
          );
          if (repo.isUnlocked) {
            await repo.saveCachedCloudSyncKey(prepared.syncKey);
          }
          return CloudSyncReport(
            pulledNew: 0,
            pulledUpdated: 0,
            pushedCount: localRecords.length,
            conflictCopiesCreated: 0,
            rollbackGuarded: false,
            newVaultRevision: nextRev,
            syncedAt: now,
            upgradedFromLegacyV1: true,
            attachmentsUploaded: attUpload.uploaded,
            skippedLargeAttachments: attUpload.skippedLarge,
          );
        } finally {
          cryptoEngine.zeroize(prepared.syncKey);
        }
      }

      for (var attempt = 0; attempt < 3; attempt++) {
        // 1. 先拉取云端密文（绝不盲目覆盖）
        final remoteBlob = await adapter.download();
        _DecodedCloudEnvelope? decodedRemote;
        Uint8List? freshSyncKey;
        try {
          if (remoteBlob != null && remoteBlob.bytes.isNotEmpty) {
            decodedRemote = await _decryptEnvelope(
              remoteBlob.bytes,
              userKey: userKey,
              masterPassword: masterPassword,
            );
          }

          // 2. 收集本地全部条目、保险库、文件夹与删除墓碑
          final localRecords = repo
              .listAllItems()
              .map(CloudSyncItemRecord.fromVaultItem)
              .toList();
          final localVaults = repo.vaults
              .map(CloudSyncVaultRecord.fromVaultSummary)
              .toList();
          final localFolders = repo
              .listFolders()
              .map(CloudSyncFolderRecord.fromVaultFolder)
              .toList();
          final localPurged = await repo.listPurgedItemIds();
          final localDeletedVaults = await repo.listDeletedVaultIds();
          final localDeletedFolders = await repo.listDeletedFolderIds();

          // 3. 逐条防覆盖三方合并（含保险库与文件夹结构）
          final merge = CloudSyncMerger.merge(
            localItems: localRecords,
            remoteSnapshot: decodedRemote?.snapshot,
            localHighestRevision: config.highestSeenRevision,
            lastSyncAt: config.lastSyncAt,
            localPurgedItemIds: localPurged,
            localVaults: localVaults,
            localFolders: localFolders,
            localDeletedVaultIds: localDeletedVaults,
            localDeletedFolderIds: localDeletedFolders,
          );

          // 4. 若有需要上传的变更、待上传的附件，或远端仍为旧版 V1 且持有主密码，则安全上传
          final now = DateTime.now().toUtc();
          final needsV1Upgrade =
              (decodedRemote?.isLegacyV1 ?? false) && hasMasterPassword;
          final legacyNeedsPassword =
              (decodedRemote?.isLegacyV1 ?? false) && !hasMasterPassword;

          final remoteAttachmentRefs =
              decodedRemote?.snapshot.attachments ??
              const <String, CloudSyncAttachmentRef>{};
          final hasUnuploadedLocalAttachment =
              adapter is CloudAttachmentStorageAdapter &&
              merge.mergedItems.any(
                (rec) =>
                    rec.deletedAt == null &&
                    rec.payload.attachments.any(
                      (a) => !remoteAttachmentRefs.containsKey(a.id),
                    ),
              );

          final shouldUpload =
              merge.needsRemoteUpload ||
              needsV1Upgrade ||
              hasUnuploadedLocalAttachment;
          final targetVaultRevision =
              (needsV1Upgrade || hasUnuploadedLocalAttachment) &&
                  !merge.needsRemoteUpload
              ? merge.nextVaultRevision + 1
              : merge.nextVaultRevision;

          // 杜绝无主密码时偷偷回退写入单设备 V1 格式导致其他设备无法同步
          final needsNewV2Wrap =
              decodedRemote == null || decodedRemote.isLegacyV1;
          if (shouldUpload && needsNewV2Wrap && !hasMasterPassword) {
            throw const CloudSyncDecryptException(
              CloudSyncFailureKind.needMasterPasswordForUpload,
              '为保证所有设备都能解密同步，首次上传或升级云端备份时请输入一次主密码',
            );
          }

          var effectiveSyncKey = decodedRemote?.v2SyncKey;
          var effectiveKdfParams = decodedRemote?.v2KdfParams;
          var effectiveWrappedSyncKey = decodedRemote?.v2WrappedSyncKey;
          if (shouldUpload && effectiveSyncKey == null) {
            final prepared = await _prepareV2Key(
              masterPassword: masterPassword!,
            );
            freshSyncKey = prepared.syncKey;
            effectiveSyncKey = prepared.syncKey;
            effectiveKdfParams = prepared.kdfParams;
            effectiveWrappedSyncKey = prepared.wrappedSyncKey;
          }

          var attachmentsUploaded = 0;
          var skippedLargeAttachments = 0;
          var mergedAttachmentRefs = Map<String, CloudSyncAttachmentRef>.from(
            remoteAttachmentRefs,
          );

          if (shouldUpload && effectiveSyncKey != null) {
            final attUpload = await _uploadMissingAttachments(
              adapter: adapter,
              syncKey: effectiveSyncKey,
              items: merge.mergedItems,
              existingRefs: mergedAttachmentRefs,
            );
            attachmentsUploaded = attUpload.uploaded;
            skippedLargeAttachments = attUpload.skippedLarge;
            mergedAttachmentRefs = attUpload.refs;

            final nextSnapshot = CloudSyncSnapshot(
              vaultRevision: targetVaultRevision,
              deviceId: config.deviceId.isEmpty ? 'safecode' : config.deviceId,
              updatedAt: now,
              items: merge.mergedItems,
              purgedItemIds: merge.purgedItemIds,
              vaults: merge.mergedVaults,
              folders: merge.mergedFolders,
              deletedVaultIds: merge.deletedVaultIds,
              deletedFolderIds: merge.deletedFolderIds,
              attachments: mergedAttachmentRefs,
            );
            try {
              await _encryptAndUpload(
                adapter,
                nextSnapshot,
                userKey: userKey,
                masterPassword: masterPassword,
                existingV2SyncKey: effectiveSyncKey,
                existingV2KdfParams: effectiveKdfParams,
                existingV2WrappedSyncKey: effectiveWrappedSyncKey,
                ifMatchEtag: remoteBlob?.etag,
              );
              if (freshSyncKey != null && repo.isUnlocked) {
                await repo.saveCachedCloudSyncKey(freshSyncKey);
              }
            } on CloudSyncPreconditionFailedException {
              if (attempt == 2) rethrow;
              continue; // 被其他设备抢先写入，立刻重新拉取合并
            }
          }

          // 5. 先应用保险库与文件夹结构（及删除墓碑），再写入条目，最后增量拉取缺失的附件本体
          await repo.applyDeletedFolderIds(
            merge.deletedFolderIds.difference(localDeletedFolders),
          );
          await repo.applyDeletedVaultIds(
            merge.deletedVaultIds.difference(localDeletedVaults),
          );
          for (final v in merge.mergedVaults) {
            if (v.isDefault) {
              final localDef = repo.defaultVault;
              if (localDef != null &&
                  v.name != localDef.name &&
                  v.updatedAt.isAfter(localDef.updatedAt)) {
                await repo.renameVault(localDef.id, v.name);
              }
            } else {
              await repo.ensureSyncedVault(
                id: v.id,
                name: v.name,
                createdAt: v.createdAt,
                updatedAt: v.updatedAt,
              );
            }
          }
          await _applyFoldersTopologically(merge.mergedFolders);

          final defaultVaultId = repo.defaultVault?.id ?? '';
          await repo.applyPurgedItems(
            merge.purgedItemIds.difference(localPurged),
          );
          for (final rec in merge.itemsToSaveLocally) {
            final targetVaultId = repo.vaults.any((v) => v.id == rec.vaultId)
                ? rec.vaultId
                : defaultVaultId;
            await repo.upsertItem(
              rec.toVaultItem(overrideVaultId: targetVaultId),
            );
          }

          var attachmentsDownloaded = 0;
          if (effectiveSyncKey != null &&
              adapter is CloudAttachmentStorageAdapter &&
              mergedAttachmentRefs.isNotEmpty) {
            final attAdapter = adapter as CloudAttachmentStorageAdapter;
            attachmentsDownloaded = await _downloadMissingAttachments(
              adapter: attAdapter,
              syncKey: effectiveSyncKey,
              items: merge.mergedItems,
              refs: mergedAttachmentRefs,
              defaultVaultId: defaultVaultId,
            );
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
            attachmentsUploaded: attachmentsUploaded,
            attachmentsDownloaded: attachmentsDownloaded,
            skippedLargeAttachments: skippedLargeAttachments,
          );
        } finally {
          if (freshSyncKey != null) cryptoEngine.zeroize(freshSyncKey);
          final key = decodedRemote?.v2SyncKey;
          if (key != null) cryptoEngine.zeroize(key);
        }
      }
      throw const CloudSyncPreconditionFailedException('多次并发写入冲突，请稍后重试');
    } finally {
      userKey.fillRange(0, userKey.length, 0);
    }
  }

  static const int maxSyncedAttachmentBytes = 25 * 1024 * 1024;
  static const _maxSnapshotBytes = 256 * 1024 * 1024;

  static String _bytesToHex(Uint8List bytes) {
    final sb = StringBuffer();
    for (final b in bytes) {
      sb.write(b.toRadixString(16).padLeft(2, '0'));
    }
    return sb.toString();
  }

  Future<({Uint8List syncKey, KdfParams kdfParams, String wrappedSyncKey})>
  _prepareV2Key({required String masterPassword}) async {
    final syncKey = cryptoEngine.generateRandomBytes(32);
    final kdfParams =
        kdfParamsOverride ??
        KdfParams(
          memoryKiB: KdfParams.minProductionMemoryKiB,
          iterations: KdfParams.minProductionIterations,
          parallelism: 1,
          salt: cryptoEngine.generateRandomBytes(32),
        );
    final material = await cryptoEngine.deriveMasterKeyMaterial(
      masterPassword: masterPassword,
      params: kdfParams,
      enforceMinParams: enforceMinKdfParams,
    );
    try {
      final wrapped = await cryptoEngine.wrapKey(
        targetKey: syncKey,
        wrappingKey: material.masterEncryptionKey,
        aad: _syncKeyWrapAad,
      );
      return (
        syncKey: syncKey,
        kdfParams: kdfParams,
        wrappedSyncKey: wrapped.toEncodedString(),
      );
    } catch (_) {
      cryptoEngine.zeroize(syncKey);
      rethrow;
    } finally {
      material.zeroize();
    }
  }

  Future<void> _applyFoldersTopologically(
    List<CloudSyncFolderRecord> folders, {
    bool? useRust,
  }) async {
    final useRustPlan =
        useRust ?? const bool.fromEnvironment('SAFECODE_RUST_BETA');
    if (useRustPlan) {
      final plan = RustVaultCrypto.open().planCloudSyncFolderOrder(
        folders: [
          for (final folder in folders)
            (id: folder.id, parentId: folder.parentId),
        ],
        existingFolderIds: [for (final folder in repo.listFolders()) folder.id],
      );
      final byId = {for (final folder in folders) folder.id: folder};
      final orphans = (plan['orphanIds'] as List).cast<String>().toSet();
      for (final id in (plan['orderedIds'] as List).cast<String>()) {
        final folder = byId[id]!;
        await repo.ensureSyncedFolder(
          id: folder.id,
          vaultId: folder.vaultId,
          name: folder.name,
          parentId: folder.parentId,
        );
      }
      for (final id in orphans) {
        final folder = byId[id]!;
        await repo.ensureSyncedFolder(
          id: folder.id,
          vaultId: folder.vaultId,
          name: folder.name,
          parentId: null,
        );
      }
      return;
    }
    final remaining = List<CloudSyncFolderRecord>.from(folders);
    final inserted = <String>{};
    for (
      var pass = 0;
      pass < folders.length + 1 && remaining.isNotEmpty;
      pass++
    ) {
      var progressed = false;
      final nextRemaining = <CloudSyncFolderRecord>[];
      for (final f in remaining) {
        final parentReady =
            f.parentId == null ||
            inserted.contains(f.parentId) ||
            repo.listFolders().any((existing) => existing.id == f.parentId);
        if (parentReady) {
          await repo.ensureSyncedFolder(
            id: f.id,
            vaultId: f.vaultId,
            name: f.name,
            parentId: f.parentId,
          );
          inserted.add(f.id);
          progressed = true;
        } else {
          nextRemaining.add(f);
        }
      }
      remaining
        ..clear()
        ..addAll(nextRemaining);
      if (!progressed) break;
    }
    // 兜底：若存在孤立父指针，降级挂载到所属保险库根目录
    for (final f in remaining) {
      await repo.ensureSyncedFolder(
        id: f.id,
        vaultId: f.vaultId,
        name: f.name,
        parentId: null,
      );
    }
  }

  Future<
    ({Map<String, CloudSyncAttachmentRef> refs, int uploaded, int skippedLarge})
  >
  _uploadMissingAttachments({
    required CloudStorageAdapter adapter,
    required Uint8List syncKey,
    required List<CloudSyncItemRecord> items,
    required Map<String, CloudSyncAttachmentRef> existingRefs,
  }) async {
    final refs = Map<String, CloudSyncAttachmentRef>.from(existingRefs);
    if (adapter is! CloudAttachmentStorageAdapter) {
      return (refs: refs, uploaded: 0, skippedLarge: 0);
    }
    final attAdapter = adapter as CloudAttachmentStorageAdapter;
    final uploadedHashes = refs.values.map((r) => r.sha256Hex).toSet();
    var uploaded = 0;
    var skippedLarge = 0;

    for (final rec in items) {
      if (rec.deletedAt != null) continue;
      for (final meta in rec.payload.attachments) {
        if (refs.containsKey(meta.id)) continue;
        if (!await repo.hasAttachmentBlob(meta.id)) continue;
        final plain = await repo.readAttachmentBytes(meta.id);
        try {
          if (plain.length > maxSyncedAttachmentBytes) {
            skippedLarge++;
            continue;
          }
          final sha256Hex = _bytesToHex(await cryptoEngine.sha256(plain));
          if (!uploadedHashes.contains(sha256Hex)) {
            final box = await cryptoEngine.encrypt(
              key: syncKey,
              plaintext: plain,
              aad: Uint8List.fromList(
                utf8.encode('safecode:cloud-att:v1:$sha256Hex'),
              ),
            );
            final encBytes = Uint8List.fromList(
              utf8.encode(box.toEncodedString()),
            );
            await attAdapter.uploadAttachment(sha256Hex, encBytes);
            uploadedHashes.add(sha256Hex);
            uploaded++;
          }
          refs[meta.id] = CloudSyncAttachmentRef(
            sha256Hex: sha256Hex,
            byteSize: plain.length,
          );
        } finally {
          cryptoEngine.zeroize(plain);
        }
      }
    }
    return (refs: refs, uploaded: uploaded, skippedLarge: skippedLarge);
  }

  Future<int> _downloadMissingAttachments({
    required CloudAttachmentStorageAdapter adapter,
    required Uint8List syncKey,
    required List<CloudSyncItemRecord> items,
    required Map<String, CloudSyncAttachmentRef> refs,
    required String defaultVaultId,
  }) async {
    var downloaded = 0;
    for (final rec in items) {
      if (rec.deletedAt != null) continue;
      final targetVaultId = repo.vaults.any((v) => v.id == rec.vaultId)
          ? rec.vaultId
          : defaultVaultId;
      for (final meta in rec.payload.attachments) {
        if (await repo.hasAttachmentBlob(meta.id)) continue;
        final ref = refs[meta.id];
        if (ref == null || ref.sha256Hex.isEmpty) continue;
        if (ref.byteSize > maxSyncedAttachmentBytes) continue;
        final encBytes = await adapter.downloadAttachment(ref.sha256Hex);
        if (encBytes == null || encBytes.isEmpty) continue;
        final box = EncryptedBox.fromEncodedString(utf8.decode(encBytes));
        final plain = await cryptoEngine.decrypt(
          box: box,
          key: syncKey,
          aad: Uint8List.fromList(
            utf8.encode('safecode:cloud-att:v1:${ref.sha256Hex}'),
          ),
        );
        try {
          final actualHash = _bytesToHex(await cryptoEngine.sha256(plain));
          if (actualHash != ref.sha256Hex) {
            throw const FormatException('云端附件完整性校验失败');
          }
          await repo.saveSyncedAttachment(
            vaultId: targetVaultId,
            itemId: rec.id,
            meta: meta,
            plaintextBytes: plain,
          );
          downloaded++;
        } finally {
          cryptoEngine.zeroize(plain);
        }
      }
    }
    return downloaded;
  }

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
    final plain = Uint8List.fromList(
      utf8.encode(jsonEncode(snapshot.toJson())),
    );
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
        kdfParams =
            kdfParamsOverride ??
            KdfParams(
              memoryKiB: KdfParams.minProductionMemoryKiB,
              iterations: KdfParams.minProductionIterations,
              parallelism: 1,
              salt: cryptoEngine.generateRandomBytes(32),
            );
        final material = await cryptoEngine.deriveMasterKeyMaterial(
          masterPassword: masterPassword,
          params: kdfParams,
          enforceMinParams: enforceMinKdfParams,
        );
        try {
          final wrapped = await cryptoEngine.wrapKey(
            targetKey: syncKey,
            wrappingKey: material.masterEncryptionKey,
            aad: _syncKeyWrapAad,
          );
          wrappedSyncKey = wrapped.toEncodedString();
        } finally {
          material.zeroize();
        }
      }
      final box = await cryptoEngine.encrypt(
        key: syncKey,
        plaintext: plain,
        aad: _syncAad,
      );
      final upload = Uint8List.fromList(
        utf8.encode(
          jsonEncode({
            'magic': 'SAFECODE_SYNC_V2',
            'kdf': kdfParams!.toJson(),
            'wrappedSyncKey': wrappedSyncKey!,
            'box': box.toJson(),
          }),
        ),
      );
      if (upload.length > _maxSnapshotBytes) {
        throw const FormatException('云端快照超过 256 MB');
      }
      await adapter.upload(upload, ifMatchEtag: ifMatchEtag);
      if (newKey != null && repo.isUnlocked) {
        await repo.saveCachedCloudSyncKey(newKey);
      }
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
        if (masterPassword != null &&
            masterPassword.isNotEmpty &&
            repo.isUnlocked) {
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
    final syncKey = await cryptoEngine.deriveLegacyCloudSyncKey(userKey);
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
