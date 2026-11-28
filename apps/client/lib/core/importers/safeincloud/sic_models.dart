import 'dart:typed_data';

import '../../vault/vault_models.dart';

enum SicFileFormat { nativeDb, xml, csv, unknown }

enum SicImportErrorCode {
  invalidPassword,
  corruptedFile,
  unsupportedVersion,
  decompressionLimitExceeded,
  xxeBlocked,
  attachmentTooLarge,
  invalidFormat,
}

class SicImportException implements Exception {
  const SicImportException(this.code, this.message, {this.fallbackHint});

  final SicImportErrorCode code;
  final String message;
  final String? fallbackHint;

  @override
  String toString() => 'SicImportException(${code.name}): $message';
}

class SicDetectedHeader {
  const SicDetectedHeader({
    required this.format,
    required this.isVerifiedVersion,
    required this.description,
    this.magic,
    this.schemaVersion,
  });

  final SicFileFormat format;
  final bool isVerifiedVersion;
  final String description;
  final int? magic;
  final int? schemaVersion;
}

class SicRawAttachment {
  const SicRawAttachment({
    required this.fileName,
    required this.mimeType,
    required this.bytes,
  });

  final String fileName;
  final String mimeType;
  final Uint8List bytes;
}

class SicParsedCard {
  const SicParsedCard({
    required this.sourceUuid,
    required this.title,
    required this.itemType,
    required this.payload,
    required this.createdAt,
    required this.updatedAt,
    this.isFavorite = false,
    this.isDeleted = false,
    this.isTemplate = false,
    this.attachments = const [],
    this.unmappedFieldNames = const [],
  });

  final String sourceUuid;
  final String title;
  final VaultItemType itemType;
  final VaultItemPayload payload;
  final bool isFavorite;
  final bool isDeleted;
  final bool isTemplate;
  final DateTime createdAt;
  final DateTime updatedAt;
  final List<SicRawAttachment> attachments;
  final List<String> unmappedFieldNames;
}

class SicParsedDatabase {
  const SicParsedDatabase({
    required this.format,
    required this.cards,
    this.schemaVersion,
    this.labels = const {},
    this.warnings = const [],
  });

  final SicFileFormat format;
  final int? schemaVersion;
  final List<SicParsedCard> cards;
  final Map<String, String> labels;
  final List<String> warnings;
}

enum DuplicateStrategy {
  skip('跳过重复项'),
  overwrite('覆盖现有项'),
  merge('智能合并字段'),
  keepBoth('保留两份');

  const DuplicateStrategy(this.labelZh);
  final String labelZh;
}

class SicMigrationReport {
  const SicMigrationReport({
    required this.totalParsed,
    required this.selectedCount,
    required this.importedCount,
    required this.skippedCount,
    required this.overwrittenCount,
    required this.mergedCount,
    required this.attachmentCount,
    required this.totpCount,
    required this.historyCount,
    this.preservedUnknownFields = const [],
    this.failedReasons = const [],
  });

  final int totalParsed;
  final int selectedCount;
  final int importedCount;
  final int skippedCount;
  final int overwrittenCount;
  final int mergedCount;
  final int attachmentCount;
  final int totpCount;
  final int historyCount;
  final List<String> preservedUnknownFields;
  final List<String> failedReasons;
}
