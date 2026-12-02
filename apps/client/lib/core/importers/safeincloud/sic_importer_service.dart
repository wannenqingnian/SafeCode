import 'dart:convert';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:uuid/uuid.dart';

import '../../crypto/rust_argon2_ffi.dart';
import '../../vault/vault_models.dart';
import '../../vault/vault_repository.dart';
import 'sic_db_codec.dart';
import 'sic_models.dart';
import 'sic_xml_csv_parser.dart';

/// SafeInCloud 完整本地导入编排器（格式识别 -> 本地解密 -> 去重冲突处理 -> 原子事务写入 -> 迁移报告）
class SicImporterService {
  SicImporterService(
    this._repo, {
    this._useRust = const bool.fromEnvironment('SAFECODE_RUST_BETA'),
  });

  final VaultRepository _repo;
  final bool _useRust;
  static const _uuid = Uuid();

  SicDetectedHeader inspectFile(Uint8List bytes, {String? fileName}) {
    return SicDbCodec.detectHeader(bytes, fileName: fileName);
  }

  Future<SicParsedDatabase> parseFile({
    required Uint8List bytes,
    String? fileName,
    String? masterPassword,
    int maxDecompressedBytes = SicDbCodec.defaultMaxDecompressedBytes,
  }) async {
    final header = inspectFile(bytes, fileName: fileName);
    switch (header.format) {
      case SicFileFormat.nativeDb:
        if (masterPassword == null || masterPassword.isEmpty) {
          throw const SicImportException(
            SicImportErrorCode.invalidPassword,
            '请输入原 SafeInCloud 保险库主密码',
          );
        }
        final decrypted = await SicDbCodec.decryptNativeDb(
          fileBytes: bytes,
          masterPassword: masterPassword,
          maxDecompressedBytes: maxDecompressedBytes,
        );
        return _parseExport(
          () => SicXmlCsvParser.parseXml(
            decrypted.xmlContent,
            sourceFormat: SicFileFormat.nativeDb,
            schemaVersion: decrypted.schemaVersion,
          ),
        );
      case SicFileFormat.xml:
        return _parseExport(
          () => SicXmlCsvParser.parseXml(
            utf8.decode(bytes),
            sourceFormat: SicFileFormat.xml,
          ),
        );
      case SicFileFormat.csv:
        return _parseExport(() => SicXmlCsvParser.parseCsv(utf8.decode(bytes)));
      case SicFileFormat.unknown:
        throw const SicImportException(
          SicImportErrorCode.invalidFormat,
          '不支持的文件格式，请选择 SafeInCloud .db / XML / CSV 文件',
        );
    }
  }

  static Future<SicParsedDatabase> _parseExport(
    SicParsedDatabase Function() parse,
  ) => const bool.fromEnvironment('SAFECODE_RUST_BETA')
      ? Isolate.run(parse)
      : Future.sync(parse);

  /// 检测候选卡片与目标保险库中的重复项，返回 `Map<sourceUuid, existingVaultItem>`
  Map<String, VaultItem> detectDuplicates({
    required String targetVaultId,
    required List<SicParsedCard> cards,
  }) {
    final existingItems = _repo.listAllItems(vaultId: targetVaultId)
        .where((i) => !i.isDeleted)
        .toList();

    if (_useRust) {
      Map<String, Object?> key(VaultItemPayload payload) => {
        'sourceId': payload.importSourceId,
        'title': payload.title,
        'username': payload.username,
        'host': _host(payload),
      };
      final indices = (RustVaultCrypto.open().matchSafeInCloudCards({
        'existing': [for (final item in existingItems) key(item.payload)],
        'incoming': [for (final card in cards) key(card.payload)],
      }) as List).cast<int?>();
      return {
        for (var i = 0; i < cards.length; i++)
          if (indices[i] case final int match)
            cards[i].sourceUuid: existingItems[match],
      };
    }

    final bySourceId = <String, VaultItem>{};
    final byFingerprint = <String, VaultItem>{};
    for (final item in existingItems) {
      if (item.payload.importSourceId != null) {
        bySourceId[item.payload.importSourceId!] = item;
      }
      byFingerprint[_fingerprint(item.payload)] = item;
    }

    final duplicates = <String, VaultItem>{};
    for (final card in cards) {
      final srcId = card.payload.importSourceId;
      if (srcId != null && bySourceId.containsKey(srcId)) {
        duplicates[card.sourceUuid] = bySourceId[srcId]!;
      } else {
        final fp = _fingerprint(card.payload);
        if (byFingerprint.containsKey(fp)) {
          duplicates[card.sourceUuid] = byFingerprint[fp]!;
        }
      }
    }
    return duplicates;
  }

  /// 执行原子导入（支持取消与事务回滚），返回详细迁移报告
  Future<SicMigrationReport> executeImport({
    required String targetVaultId,
    required SicParsedDatabase parsed,
    required Set<String> selectedSourceUuids,
    required DuplicateStrategy duplicateStrategy,
    bool Function()? isCancelled,
    void Function(int done, int total)? onProgress,
  }) async {
    final selectedCards = parsed.cards
        .where((c) => selectedSourceUuids.contains(c.sourceUuid))
        .toList();
    final duplicates = detectDuplicates(
      targetVaultId: targetVaultId,
      cards: selectedCards,
    );

    var skipped = 0;
    var overwritten = 0;
    var merged = 0;
    var attachmentCount = 0;
    var totpCount = 0;
    var historyCount = 0;
    final preservedUnknown = <String>[];
    final failedReasons = <String>[];

    final batch = <({
      VaultItem item,
      List<({String fileName, String mimeType, Uint8List bytes})> rawAttachments,
    })>[];

    for (final card in selectedCards) {
      preservedUnknown.addAll(card.unmappedFieldNames);
      final existing = duplicates[card.sourceUuid];
      final rawAtts = card.attachments
          .map((a) => (fileName: a.fileName, mimeType: a.mimeType, bytes: a.bytes))
          .toList();

      if (existing != null) {
        switch (duplicateStrategy) {
          case DuplicateStrategy.skip:
            skipped++;
            continue;
          case DuplicateStrategy.overwrite:
            overwritten++;
            attachmentCount += rawAtts.length;
            if (card.payload.totpUri.isNotEmpty) totpCount++;
            historyCount += card.payload.passwordHistory.length;
            batch.add((
              item: existing.copyWith(
                type: card.itemType,
                payload: card.payload,
                isFavorite: card.isFavorite,
                deletedAt: card.isDeleted ? card.updatedAt : null,
                clearDeletedAt: !card.isDeleted,
              ),
              rawAttachments: rawAtts,
            ));
          case DuplicateStrategy.merge:
            merged++;
            attachmentCount += rawAtts.length;
            if (card.payload.totpUri.isNotEmpty) totpCount++;
            historyCount += card.payload.passwordHistory.length;
            final mergedPayload = _useRust
                ? _mergePayloadsNative(existing.payload, card.payload)
                : _mergePayloads(existing.payload, card.payload);
            batch.add((
              item: existing.copyWith(
                payload: mergedPayload,
                isFavorite: existing.isFavorite || card.isFavorite,
              ),
              rawAttachments: rawAtts,
            ));
          case DuplicateStrategy.keepBoth:
            attachmentCount += rawAtts.length;
            if (card.payload.totpUri.isNotEmpty) totpCount++;
            historyCount += card.payload.passwordHistory.length;
            final taggedPayload = card.payload.copyWith(
              tags: {...card.payload.tags, 'SafeInCloud 导入'}.toList(),
            );
            batch.add((
              item: VaultItem(
                id: _uuid.v4(),
                vaultId: targetVaultId,
                type: card.itemType,
                payload: taggedPayload,
                isFavorite: card.isFavorite,
                createdAt: card.createdAt,
                updatedAt: card.updatedAt,
                deletedAt: card.isDeleted ? card.updatedAt : null,
              ),
              rawAttachments: rawAtts,
            ));
        }
      } else {
        attachmentCount += rawAtts.length;
        if (card.payload.totpUri.isNotEmpty) totpCount++;
        historyCount += card.payload.passwordHistory.length;
        batch.add((
          item: VaultItem(
            id: _uuid.v4(),
            vaultId: targetVaultId,
            type: card.itemType,
            payload: card.payload,
            isFavorite: card.isFavorite,
            createdAt: card.createdAt,
            updatedAt: card.updatedAt,
            deletedAt: card.isDeleted ? card.updatedAt : null,
          ),
          rawAttachments: rawAtts,
        ));
      }
    }

    final written = await _repo.importBatchAtomically(
      vaultId: targetVaultId,
      entries: batch,
      isCancelled: isCancelled,
      onProgress: onProgress,
    );

    return SicMigrationReport(
      totalParsed: parsed.cards.length,
      selectedCount: selectedCards.length,
      importedCount: written,
      skippedCount: skipped,
      overwrittenCount: overwritten,
      mergedCount: merged,
      attachmentCount: attachmentCount,
      totpCount: totpCount,
      historyCount: historyCount,
      preservedUnknownFields: preservedUnknown,
      failedReasons: failedReasons,
    );
  }

  static VaultItemPayload _mergePayloadsNative(
    VaultItemPayload existing,
    VaultItemPayload incoming,
  ) {
    Map<String, Object?> fields(VaultItemPayload payload) => {
      'username': payload.username,
      'password': payload.password,
      'email': payload.email,
      'phone': payload.phone,
      'totpUri': payload.totpUri,
      'notes': payload.notes,
      'urls': payload.urls,
      'tags': payload.tags,
      'customFields': [for (final field in payload.customFields) field.toJson()],
      'extraFields': [
        for (final entry in payload.extraFields.entries) [entry.key, entry.value],
      ],
      'passwordHistory': [
        for (final entry in payload.passwordHistory) entry.toJson(),
      ],
    };
    final result = RustVaultCrypto.open().mergeSafeInCloudFields([
      fields(existing),
      fields(incoming),
    ]) as Map<String, dynamic>;
    final merged = VaultItemPayload.fromJson({
      ...result,
      'extraFields': {
        for (final pair in (result['extraFields'] as List).cast<List>())
          pair[0] as String: pair[1] as String,
      },
    });
    return existing.copyWith(
      username: merged.username,
      password: merged.password,
      email: merged.email,
      phone: merged.phone,
      totpUri: merged.totpUri,
      notes: merged.notes,
      urls: merged.urls,
      tags: merged.tags,
      customFields: merged.customFields,
      extraFields: merged.extraFields,
      passwordHistory: merged.passwordHistory,
    );
  }

  static VaultItemPayload _mergePayloads(
    VaultItemPayload existing,
    VaultItemPayload incoming,
  ) {
    return existing.copyWith(
      username: existing.username.isNotEmpty ? existing.username : incoming.username,
      password: existing.password.isNotEmpty ? existing.password : incoming.password,
      email: existing.email.isNotEmpty ? existing.email : incoming.email,
      phone: existing.phone.isNotEmpty ? existing.phone : incoming.phone,
      totpUri: existing.totpUri.isNotEmpty ? existing.totpUri : incoming.totpUri,
      notes: existing.notes.isNotEmpty
          ? (incoming.notes.isNotEmpty && incoming.notes != existing.notes
              ? '${existing.notes}\n---\n${incoming.notes}'
              : existing.notes)
          : incoming.notes,
      urls: {...existing.urls, ...incoming.urls}.toList(),
      tags: {...existing.tags, ...incoming.tags}.toList(),
      customFields: [...existing.customFields, ...incoming.customFields],
      extraFields: {...incoming.extraFields, ...existing.extraFields},
      passwordHistory: [...existing.passwordHistory, ...incoming.passwordHistory],
    );
  }

  static String _host(VaultItemPayload payload) => payload.urls.isEmpty
        ? ''
        : (Uri.tryParse(payload.urls.first)?.host ?? payload.urls.first);

  static String _fingerprint(VaultItemPayload p) {
    final host = _host(p).toLowerCase();
    return '${p.title.trim().toLowerCase()}|${p.username.trim().toLowerCase()}|$host';
  }
}
