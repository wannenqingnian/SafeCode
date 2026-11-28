import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/crypto/crypto_models.dart';
import 'package:safecode/core/importers/general_importer_exporter.dart';
import 'package:safecode/core/update/update_service.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

void main() {
  setUpAll(() {
    sqfliteFfiInit();
  });

  test('All GeneralImportSource formats round-trip export -> import', () async {
    final tempDir = await Directory.systemTemp.createTemp('export_test_');
    final db = VaultDatabase(
      customPath: p.join(tempDir.path, 'vault.db'),
      databaseFactoryOverride: databaseFactoryFfi,
    );
    final crypto = DartCryptoEngine();
    final repo = VaultRepository(database: db, crypto: crypto);
    try {
      await repo.initializeNewVault(
        masterPassword: 'TestMasterPassword!123',
        kdfParamsOverride: KdfParams(
          memoryKiB: 1024,
          iterations: 1,
          parallelism: 1,
          salt: crypto.generateRandomBytes(32),
        ),
        enforceMinKdfParams: false,
      );

      final vaultId = repo.vaults.first.id;
      await repo.createItem(
        vaultId: vaultId,
        type: VaultItemType.websiteLogin,
        isFavorite: true,
        payload: const VaultItemPayload(
          title: 'GitHub Account',
          username: 'octocat',
          password: 'S3cur3!Password',
          email: 'octocat@github.com',
          urls: ['https://github.com'],
          totpUri: 'otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP',
          tags: ['Dev', 'Work'],
          notes: 'Primary developer login',
        ),
      );

      final svc = GeneralImporterExporter(repo: repo, crypto: crypto);

      for (final format in GeneralImportSource.values) {
        final exported = svc.exportByFormat(format: format, vaultId: vaultId);
        expect(exported.trim(), isNotEmpty, reason: 'Empty export for $format');

        final reimported = svc.parseGeneralImport(
          source: format,
          content: exported,
          targetVaultId: vaultId,
        );
        expect(reimported.length, 1, reason: 'Round-trip count for $format');
        final item = reimported.first;
        expect(
          item.payload.title,
          'GitHub Account',
          reason: 'Title for $format',
        );
        expect(
          item.payload.username,
          'octocat',
          reason: 'Username for $format',
        );
        expect(
          item.payload.password,
          'S3cur3!Password',
          reason: 'Password for $format',
        );
        expect(
          item.payload.urls,
          contains('https://github.com'),
          reason: 'URL for $format',
        );
        expect(
          item.payload.notes,
          'Primary developer login',
          reason: 'Notes for $format',
        );
      }
    } finally {
      await db.close();
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    }
  });

  test('UpdateService compares versions and selects matching GitHub assets', () {
    expect(UpdateService.compareVersions('0.1.0', '0.1.1'), greaterThan(0));
    expect(UpdateService.compareVersions('0.1.0', 'v0.2.0'), greaterThan(0));
    expect(UpdateService.compareVersions('0.1.0', 'v0.1.0'), 0);
    expect(UpdateService.compareVersions('1.0.0', '0.9.9'), lessThan(0));

    final parsed = UpdateService.parseReleaseJson(
      {
        'tag_name': 'v0.2.0',
        'html_url':
            'https://github.com/wannenqingnian/SafeCode/releases/tag/v0.2.0',
        'body': '新增导出格式对齐与自动更新检测',
        'published_at': '2026-11-28T10:00:00Z',
        'assets': [
          {
            'name': 'SafeCode-v0.2.0-android-arm64.apk',
            'browser_download_url':
                'https://github.com/wannenqingnian/SafeCode/releases/download/v0.2.0/SafeCode-v0.2.0-android-arm64.apk',
            'size': 30476346,
          },
          {
            'name': 'SafeCode-v0.2.0-windows-x64-setup.exe',
            'browser_download_url':
                'https://github.com/wannenqingnian/SafeCode/releases/download/v0.2.0/SafeCode-v0.2.0-windows-x64-setup.exe',
            'size': 13935000,
          },
          {
            'name': 'SafeCode-v0.2.0-linux-x64.tar.gz',
            'browser_download_url':
                'https://github.com/wannenqingnian/SafeCode/releases/download/v0.2.0/SafeCode-v0.2.0-linux-x64.tar.gz',
            'size': 18500000,
          },
        ],
      },
      current: '0.1.0',
      platformOverride: 'windows',
    );

    expect(parsed.hasUpdate, isTrue);
    expect(parsed.latestVersion, '0.2.0');
    expect(
      parsed.recommendedAsset?.name,
      'SafeCode-v0.2.0-windows-x64-setup.exe',
    );

    final androidAsset = UpdateService.pickPlatformAsset(
      parsed.assets,
      platformOverride: 'android',
    );
    expect(androidAsset?.name, 'SafeCode-v0.2.0-android-arm64.apk');

    final linuxAsset = UpdateService.pickPlatformAsset(
      parsed.assets,
      platformOverride: 'linux',
    );
    expect(linuxAsset?.name, 'SafeCode-v0.2.0-linux-x64.tar.gz');
  });
}
