import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/dart.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/crypto/crypto_models.dart';
import 'package:safecode/core/importers/general_importer_exporter.dart';
import 'package:safecode/core/security/android_security_service.dart';
import 'package:safecode/core/state/vault_providers.dart';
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
            'digest': 'sha256:${'a' * 64}',
            'size': 30476346,
          },
          {
            'name': 'SafeCode-v0.2.0-windows-x64-setup.exe',
            'browser_download_url':
                'https://github.com/wannenqingnian/SafeCode/releases/download/v0.2.0/SafeCode-v0.2.0-windows-x64-setup.exe',
            'digest': 'sha256:${'a' * 64}',
            'size': 13935000,
          },
          {
            'name': 'SafeCode-v0.2.0-linux-x64.tar.gz',
            'browser_download_url':
                'https://github.com/wannenqingnian/SafeCode/releases/download/v0.2.0/SafeCode-v0.2.0-linux-x64.tar.gz',
            'digest': 'sha256:${'a' * 64}',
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
  test('Update metadata refuses a different repository and unauthenticated assets', () {
    const name = 'SafeCode-v9.0.0-android-arm64.apk';
    const official = '${UpdateService.releasesPageUrl}/download/v9.0.0/$name';
    final result = UpdateService.parseReleaseJson({
      'tag_name': 'v9.0.0',
      'html_url': 'https://example.invalid/install',
      'assets': [
        {'name': name, 'size': 1024, 'browser_download_url': official},
        {
          'name': name,
          'size': 1024,
          'digest': 'sha256:${'a' * 64}',
          'browser_download_url': official.replaceFirst('github.com', 'example.invalid'),
        },
      ],
    }, platformOverride: 'android');
    expect(result.hasUpdate, isTrue);
    expect(result.releaseUrl, '${UpdateService.releasesPageUrl}/tag/v9.0.0');
    expect(result.assets, isEmpty);
    expect(result.recommendedAsset, isNull);
  });

  test('Streaming updates keep only packages that match the expected SHA-256', () async {
    final bytes = Uint8List.fromList(List.generate(192 * 1024 + 3, (i) => (i * 31) & 255));
    final digest = (await const DartSha256().hash(bytes)).bytes
        .map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
    var downloads = 0;
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    server.listen((request) async {
      downloads++;
      request.response.contentLength = bytes.length;
      request.response.add(bytes);
      await request.response.close();
    });
    final client = _LocalUpdateClient(server.port);
    addTearDown(client.dispose);
    final dir = await Directory.systemTemp.createTemp('safecode_update_校验_');
    addTearDown(() async {
      for (final entry in await dir.list().toList()) {
        if (entry is Directory) {
          for (final part in await entry.list().toList()) {
            await part.delete();
          }
        }
        await entry.delete();
      }
      await dir.delete();
    });
    final service = UpdateService(httpClient: client);
    UpdateAsset asset(String digest) => UpdateAsset(
      name: 'SafeCode-v9.0.0-android-arm64.apk',
      downloadUrl: '${UpdateService.releasesPageUrl}/download/v9.0.0/SafeCode-v9.0.0-android-arm64.apk',
      sizeBytes: bytes.length,
      digest: 'sha256:$digest',
    );
    await expectLater(
      service.downloadAsset(asset('0' * 64), targetDirOverride: dir),
      throwsFormatException,
    );
    expect(await dir.list().isEmpty, isTrue);
    final verified = await service.downloadAsset(
      asset(digest),
      targetDirOverride: dir,
    );
    expect(await verified.readAsBytes(), bytes);
    final beforeReusing = downloads;
    await service.downloadAsset(asset(digest), targetDirOverride: dir);
    expect(downloads, beforeReusing);
    final corrupt = Uint8List.fromList(bytes)..[0] ^= 1;
    await verified.writeAsBytes(corrupt);
    final replaced = await service.downloadAsset(asset(digest), targetDirOverride: dir);
    expect(downloads, beforeReusing + 1);
    expect(await replaced.readAsBytes(), bytes);
  });

  test('UpdateService resumes interrupted downloads via HTTP Range and reuses verified cache', () async {
    final bytes = 'SafeCode package fixture'.codeUnits;
    const expectedDigest =
        '444186f659e6845fcd11f22fd69d5cbd01837bdfba29588359035b15dabe215b';
    var requestCount = 0;
    String? secondRangeHeader;

    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    server.listen((request) async {
      requestCount++;
      if (requestCount == 1) {
        // 模拟第一次下载在传输一半时网络中断
        final socket = await request.response.detachSocket(writeHeaders: false);
        socket.add(
          'HTTP/1.1 200 OK\r\n'
                  'Content-Length: ${bytes.length}\r\n'
                  'Connection: close\r\n\r\n'
              .codeUnits,
        );
        socket.add(bytes.sublist(0, 10));
        await socket.flush();
        socket.destroy();
        return;
      }
      secondRangeHeader = request.headers.value(HttpHeaders.rangeHeader);
      expect(secondRangeHeader, 'bytes=10-');
      request.response.statusCode = HttpStatus.partialContent;
      request.response.headers.set(
        HttpHeaders.contentRangeHeader,
        'bytes 10-${bytes.length - 1}/${bytes.length}',
      );
      request.response.contentLength = bytes.length - 10;
      request.response.add(bytes.sublist(10));
      await request.response.close();
    });

    final client = _LocalUpdateClient(server.port);
    addTearDown(client.dispose);
    final dir = await Directory.systemTemp.createTemp('safecode_update_resume_');
    addTearDown(() async {
      if (await dir.exists()) {
        await dir.delete(recursive: true);
      }
    });

    final service = UpdateService(httpClient: client);
    final asset = UpdateAsset(
      name: 'SafeCode-v9.0.0-android-arm64.apk',
      downloadUrl:
          '${UpdateService.releasesPageUrl}/download/v9.0.0/SafeCode-v9.0.0-android-arm64.apk',
      sizeBytes: bytes.length,
      digest: 'sha256:$expectedDigest',
    );

    // 第一次下载中断
    await expectLater(
      service.downloadAsset(asset, targetDirOverride: dir),
      throwsA(isA<HttpException>()),
    );

    // 第二次自动从第 10 字节断点续传并完成校验
    final progressPoints = <int>[];
    final resumed = await service.downloadAsset(
      asset,
      targetDirOverride: dir,
      onProgress: (r, _) => progressPoints.add(r),
    );
    expect(secondRangeHeader, 'bytes=10-');
    expect(progressPoints.first, 10);
    expect(progressPoints.last, bytes.length);
    expect(await resumed.readAsBytes(), bytes);
    expect(requestCount, 2);

    // 第三次调用直接复用已通过 SHA-256 校验的本地安装包，不再发起网络请求
    final cached = await service.downloadAsset(asset, targetDirOverride: dir);
    expect(cached.path, resumed.path);
    expect(requestCount, 2);
  });

  test('VaultSessionNotifier suspends idle auto-lock during active update downloads', () async {
    TestWidgetsFlutterBinding.ensureInitialized();
    final db = VaultDatabase(
      customPath: inMemoryDatabasePath,
      databaseFactoryOverride: databaseFactoryFfi,
    );
    addTearDown(db.close);
    final crypto = DartCryptoEngine();
    final repo = VaultRepository(database: db, crypto: crypto);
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

    final notifier = VaultSessionNotifier(
      repo,
      AndroidSecurityService(),
      idleLockDuration: const Duration(milliseconds: 80),
    );
    addTearDown(notifier.dispose);
    await notifier.checkStatus();
    expect(notifier.state.status, VaultAuthStatus.unlocked);

    // 模拟更新下载开始：暂缓空闲锁定
    notifier.suspendAutoLock();
    expect(notifier.isAutoLockSuspended, isTrue);
    await Future<void>.delayed(const Duration(milliseconds: 160));
    expect(notifier.state.status, VaultAuthStatus.unlocked);

    // 下载结束恢复自动锁定后，空闲计时器重新生效
    notifier.resumeAutoLock();
    expect(notifier.isAutoLockSuspended, isFalse);
    await Future<void>.delayed(const Duration(milliseconds: 160));
    expect(notifier.state.status, VaultAuthStatus.locked);
  });

  test('UpdateService auto-fails over across mirrors on HTTP error and SHA-256 mismatch', () async {
    final prevOverrides = HttpOverrides.current;
    HttpOverrides.global = null;
    addTearDown(() => HttpOverrides.global = prevOverrides);
    final validBytes = Uint8List.fromList(List<int>.generate(4096, (i) => (i * 19 + 5) & 0xff));
    final tamperedBytes = Uint8List.fromList(List<int>.from(validBytes)..[0] ^= 0xff);
    final digestHex = (await const DartSha256().hash(validBytes))
        .bytes
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join();

    // 验证候选线路构建：过滤非 HTTPS 前缀并始终保留官方直连兜底
    final candidates = UpdateService.buildCandidateDownloadSources(
      'https://github.com/wannenqingnian/SafeCode/releases/download/v0.2.0/SafeCode-v0.2.0-android-arm64.apk',
      mirrorPrefixesOverride: [
        'http://insecure.example.com/',
        'https://mirror1.example.com/',
        'https://mirror2.example.com',
      ],
    );
    expect(candidates.map((c) => c.uri.host).toList(), [
      'mirror1.example.com',
      'mirror2.example.com',
      'github.com',
    ]);

    final requestedHosts = <String>[];
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    server.listen((req) async {
      final host = req.uri.queryParameters['origHost'] ?? '';
      requestedHosts.add(host);
      if (host == 'mirror1.example.com') {
        req.response.statusCode = HttpStatus.badGateway;
        await req.response.close();
        return;
      }
      if (host == 'mirror2.example.com') {
        req.response.statusCode = HttpStatus.ok;
        req.response.contentLength = tamperedBytes.length;
        req.response.add(tamperedBytes);
        await req.response.close();
        return;
      }
      req.response.statusCode = HttpStatus.ok;
      req.response.contentLength = validBytes.length;
      req.response.add(validBytes);
      await req.response.close();
    });

    final tempRoot = await Directory.systemTemp.createTemp('safecode_mirror_test_');
    addTearDown(() => tempRoot.delete(recursive: true));

    final asset = UpdateAsset(
      name: 'SafeCode-v0.2.0-android-arm64.apk',
      downloadUrl:
          'https://github.com/wannenqingnian/SafeCode/releases/download/v0.2.0/SafeCode-v0.2.0-android-arm64.apk',
      sizeBytes: validBytes.length,
      digest: 'sha256:$digestHex',
    );

    final sourceLabels = <String>[];
    final client = _LocalUpdateClient(server.port);
    addTearDown(client.dispose);
    final service = UpdateService(httpClient: client);

    final file = await service.downloadAsset(
      asset,
      targetDirOverride: tempRoot,
      mirrorPrefixesOverride: const [
        'https://mirror1.example.com/',
        'https://mirror2.example.com/',
      ],
      onSourceChanged: sourceLabels.add,
    );

    expect(requestedHosts, [
      'mirror1.example.com',
      'mirror2.example.com',
      'github.com',
    ]);
    expect(sourceLabels, [
      '国内加速 (mirror1.example.com)',
      '国内加速 (mirror2.example.com)',
      'GitHub 官方直连',
    ]);
    expect(await file.readAsBytes(), equals(validBytes));
  });

}

class _LocalUpdateClient implements HttpClient {
  _LocalUpdateClient(this.port);

  final int port;
  final HttpClient _client = HttpClient();

  @override
  Future<HttpClientRequest> getUrl(Uri url) => _client.getUrl(
        Uri.http('127.0.0.1:$port', url.path, {'origHost': url.host}),
      );

  void dispose() => _client.close(force: true);

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
