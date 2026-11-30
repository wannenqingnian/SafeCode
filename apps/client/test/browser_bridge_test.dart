import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/bridge/browser_bridge_server.dart';
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/crypto/crypto_models.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

void main() {
  setUpAll(() {
    sqfliteFfiInit();
  });

  test('BrowserBridgeServer enforces origin security, ECDH pairing, replay protection, match, save & update', () async {
    final db = VaultDatabase(
      customPath: inMemoryDatabasePath,
      databaseFactoryOverride: databaseFactoryFfi,
    );
    addTearDown(db.close);
    final crypto = DartCryptoEngine();
    final repo = VaultRepository(database: db, crypto: crypto);
    await repo.initializeNewVault(
      masterPassword: 'BridgeMasterPassword!123',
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
      payload: const VaultItemPayload(
        title: 'GitHub',
        username: 'octocat',
        password: 'OldPassword!1',
        urls: ['https://github.com/login'],
      ),
    );
    await repo.createItem(
      vaultId: vaultId,
      type: VaultItemType.bankCard,
      payload: const VaultItemPayload(
        title: '招商银行 Visa',
        extraFields: {
          'cardholder': 'ZHANG SAN',
          'cardNumber': '4242424242424242',
          'expiry': '08/29',
          'cvv': '123',
          'bankName': 'CMB',
        },
      ),
    );
    await repo.createItem(
      vaultId: vaultId,
      type: VaultItemType.identity,
      payload: const VaultItemPayload(
        title: '个人身份',
        email: 'zhangsan@example.com',
        phone: '13800138000',
        extraFields: {
          'fullName': '张三',
          'address': '上海市浦东新区世纪大道 100 号',
        },
      ),
    );

    var mutationCount = 0;
    final bridge = BrowserBridgeServer(
      repository: repo,
      port: 0,
      onVaultMutated: () async => mutationCount++,
    );
    final port = await bridge.start();
    addTearDown(bridge.stop);

    final client = HttpClient();
    addTearDown(() => client.close(force: true));

    Future<({int status, Map<String, dynamic> body})> postJson(
      String path,
      Map<String, dynamic> data, {
      String origin = 'chrome-extension://abcdefghijklmnop',
    }) async {
      final req = await client.postUrl(Uri.http('127.0.0.1:$port', path));
      req.headers.set('Origin', origin);
      req.headers.contentType = ContentType.json;
      req.write(jsonEncode(data));
      final resp = await req.close();
      final text = await utf8.decodeStream(resp);
      return (status: resp.statusCode, body: jsonDecode(text) as Map<String, dynamic>);
    }

    // 1. 拒绝普通网页 Origin（防 CSRF / DNS Rebinding）
    final evilResp = await postJson(
      '/v1/pair',
      {'pairingCode': '000000'},
      origin: 'https://evil.example.com',
    );
    expect(evilResp.status, HttpStatus.forbidden);

    // 2. 正常 X25519 配对流程
    final pairingCode = bridge.generatePairingCode();
    final x25519 = X25519();
    final clientKp = await x25519.newKeyPair();
    final clientPub = await clientKp.extractPublicKey();

    final pairResp = await postJson('/v1/pair', {
      'clientId': 'ext-chrome-1',
      'clientName': 'Chrome SafeCode',
      'pairingCode': pairingCode,
      'clientPublicKey': base64Encode(clientPub.bytes),
    });
    expect(pairResp.status, HttpStatus.ok);
    expect(pairResp.body['ok'], isTrue);
    expect(bridge.activePairingCode, isNull); // 一次性配对码已消耗

    final serverRaw = base64Decode(pairResp.body['serverPublicKey'] as String);
    final serverPub = SimplePublicKey(serverRaw, type: KeyPairType.x25519);
    final shared = await x25519.sharedSecretKey(keyPair: clientKp, remotePublicKey: serverPub);
    final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
    final bridgeKey = await hkdf.deriveKey(
      secretKey: shared,
      nonce: utf8.encode(pairingCode),
      info: utf8.encode('safecode-bridge-v1'),
    );
    final aes = AesGcm.with256bits();

    var seq = 0;
    Future<({int status, Map<String, dynamic> body})> callRpc(
      String method,
      Map<String, dynamic> params, {
      int? seqOverride,
    }) async {
      final useSeq = seqOverride ?? ++seq;
      final iv = crypto.generateRandomBytes(12);
      final box = await aes.encrypt(
        utf8.encode(jsonEncode({'seq': useSeq, 'method': method, 'params': params})),
        secretKey: bridgeKey,
        nonce: iv,
      );
      final wire = Uint8List.fromList([...box.cipherText, ...box.mac.bytes]);
      final res = await postJson('/v1/rpc', {
        'clientId': 'ext-chrome-1',
        'iv': base64Encode(iv),
        'ct': base64Encode(wire),
      });
      if (res.status != HttpStatus.ok) return res;
      final rIv = base64Decode(res.body['iv'] as String);
      final rCt = base64Decode(res.body['ct'] as String);
      final pt = await aes.decrypt(
        SecretBox(rCt.sublist(0, rCt.length - 16), nonce: rIv, mac: Mac(rCt.sublist(rCt.length - 16))),
        secretKey: bridgeKey,
      );
      return (status: res.status, body: jsonDecode(utf8.decode(pt)) as Map<String, dynamic>);
    }

    // 3. 严格域名匹配 + 返回银行卡与身份条目
    final matchResp = await callRpc('match', {'url': 'https://github.com/settings'});
    expect(matchResp.status, HttpStatus.ok);
    expect((matchResp.body['logins'] as List).length, 1);
    expect((matchResp.body['logins'] as List).first['username'], 'octocat');
    expect((matchResp.body['cards'] as List).length, 1);
    expect((matchResp.body['cards'] as List).first['cardNumber'], '4242424242424242');
    expect((matchResp.body['identities'] as List).length, 1);
    expect((matchResp.body['identities'] as List).first['fullName'], '张三');

    // 钓鱼域名不匹配
    final phishResp = await callRpc('match', {'url': 'https://evil-github.com/login'});
    expect((phishResp.body['logins'] as List), isEmpty);

    // 4. 重放攻击被拒绝
    final replayResp = await callRpc('status', {}, seqOverride: seq);
    expect(replayResp.status, HttpStatus.conflict);

    // 5. 浏览器扩展保存新凭据 + 更新旧密码 -> 写回桌面主库并触发同步回调
    final saveResp = await callRpc('save_credential', {
      'title': 'Example App',
      'url': 'https://app.example.com/signin',
      'username': 'alice@example.com',
      'password': 'NewPassword#2026',
    });
    expect(saveResp.body['ok'], isTrue);
    final savedId = saveResp.body['id'] as String;
    expect(mutationCount, 1);

    final updateResp = await callRpc('update_credential', {
      'id': savedId,
      'password': 'RotatedPassword#2027',
    });
    expect(updateResp.body['ok'], isTrue);
    expect(mutationCount, 2);

    final updated = repo.listAllItems().firstWhere((e) => e.id == savedId);
    expect(updated.payload.password, 'RotatedPassword#2027');

    // 6. Passkey RPC：保存 -> 列表查询（不含私钥 + 严格 RP 隔离）-> 获取私钥 -> 锁库保护
    final credId = base64UrlEncode(List<int>.generate(32, (i) => i + 1)).replaceAll('=', '');
    final userHandle = base64UrlEncode(utf8.encode('user-octocat')).replaceAll('=', '');
    final fakePkcs8 = base64UrlEncode(List<int>.generate(138, (i) => (i * 7) & 0xff)).replaceAll('=', '');

    final pkSave = await callRpc('passkey_save', {
      'rpId': 'github.com',
      'rpName': 'GitHub',
      'origin': 'https://github.com',
      'credentialId': credId,
      'userHandle': userHandle,
      'username': 'octocat',
      'privateKeyPkcs8': fakePkcs8,
    });
    expect(pkSave.body['ok'], isTrue);
    expect(mutationCount, 3);

    // 应自动合并到已有的 GitHub 登录条目，而非重复创建
    final githubItems = repo.listAllItems().where((e) => e.payload.title == 'GitHub').toList();
    expect(githubItems.length, 1);
    expect(githubItems.first.payload.passkeys.length, 1);
    expect(githubItems.first.payload.passkeys.first.credentialId, credId);

    // passkey_list 绝不泄露 privateKeyPkcs8
    final pkList = await callRpc('passkey_list', {'rpId': 'github.com'});
    expect(pkList.body['ok'], isTrue);
    final pkRows = pkList.body['passkeys'] as List;
    expect(pkRows.length, 1);
    expect(pkRows.first['credentialId'], credId);
    expect((pkRows.first as Map).containsKey('privateKeyPkcs8'), isFalse);

    // 不同 RP 隔离
    final otherList = await callRpc('passkey_list', {'rpId': 'evil-github.com'});
    expect((otherList.body['passkeys'] as List), isEmpty);

    // passkey_get_secret 返回正确私钥，跨 RP 被拒
    final pkSecret = await callRpc('passkey_get_secret', {
      'rpId': 'github.com',
      'credentialId': credId,
    });
    expect(pkSecret.body['ok'], isTrue);
    expect(pkSecret.body['privateKeyPkcs8'], fakePkcs8);

    final wrongRpSecret = await callRpc('passkey_get_secret', {
      'rpId': 'evil-github.com',
      'credentialId': credId,
    });
    expect(wrongRpSecret.body['ok'], isFalse);

    // 锁库后拒绝暴露 Passkey
    repo.lock();
    final lockedList = await callRpc('passkey_list', {'rpId': 'github.com'});
    expect(lockedList.body['locked'], isTrue);
    expect((lockedList.body['passkeys'] as List), isEmpty);
    final lockedSecret = await callRpc('passkey_get_secret', {
      'rpId': 'github.com',
      'credentialId': credId,
    });
    expect(lockedSecret.body['ok'], isFalse);
    expect(lockedSecret.body['error'], 'vault_locked');
  });
}
