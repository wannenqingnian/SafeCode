import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:pointycastle/asn1.dart';
import 'package:pointycastle/export.dart' as pc;
import 'package:safecode/core/bridge/browser_bridge_server.dart';
import 'package:safecode/core/bridge/desktop_passkey.dart';
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/crypto/crypto_models.dart';
import 'package:safecode/core/crypto/rust_argon2_ffi.dart';
import 'package:safecode/core/vault/vault_database.dart';
import 'package:safecode/core/vault/vault_models.dart';
import 'package:safecode/core/vault/vault_repository.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

class _LoopbackHttpOverrides extends HttpOverrides {}

Future<bool> verifyEs256Assertion({
  required Uint8List spkiDer,
  required Uint8List authData,
  required Uint8List clientData,
  required Uint8List signatureDer,
}) async {
  final spki = (ASN1Parser(spkiDer).nextObject() as ASN1Sequence).elements!;
  final signature = (ASN1Parser(signatureDer).nextObject() as ASN1Sequence)
      .elements!
      .cast<ASN1Integer>();
  final curve = pc.ECCurve_secp256r1();
  final point = Uint8List.fromList((spki[1] as ASN1BitString).stringValues!);
  final verifier = pc.ECDSASigner(pc.SHA256Digest())
    ..init(
      false,
      pc.PublicKeyParameter(
        pc.ECPublicKey(curve.curve.decodePoint(point), curve),
      ),
    );
  return verifier.verifySignature(
    Uint8List.fromList([
      ...authData,
      ...(await Sha256().hash(clientData)).bytes,
    ]),
    pc.ECSignature(signature[0].integer!, signature[1].integer!),
  );
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(() {
    sqfliteFfiInit();
    if (const bool.fromEnvironment('SAFECODE_RUST_BETA')) {
      expect(RustArgon2Ffi.isAvailable, isTrue);
    }
  });

  test('Desktop passkeys can sign across Dart and Rust key formats', () async {
    final rust = RustVaultCrypto.open();
    Uint8List decode(String value) =>
        base64Url.decode(base64Url.normalize(value));
    String challenge(List<int> bytes) =>
        base64Url.encode(bytes).replaceAll('=', '');
    for (final creator in [null, rust]) {
      final created = DesktopPasskey.create(
        rpId: 'login.example',
        origin: 'https://login.example',
        challenge: challenge(Uint8List(16)..fillRange(0, 16, 1)),
        userHandle: 'dXNlcg',
        username: 'test',
        rust: creator,
      );
      final signed = DesktopPasskey.sign(
        passkey: created.passkey,
        origin: 'https://login.example',
        challenge: challenge(Uint8List(16)..fillRange(0, 16, 2)),
        rust: creator == null ? rust : null,
      );
      expect(
        await verifyEs256Assertion(
          spkiDer: decode(created.response['publicKeySpki'] as String),
          authData: decode(signed['authenticatorData'] as String),
          clientData: decode(signed['clientDataJSON'] as String),
          signatureDer: decode(signed['signature'] as String),
        ),
        isTrue,
      );
    }
  }, skip: !const bool.fromEnvironment('SAFECODE_RUST_BETA'));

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
        extraFields: {'fullName': '张三', 'address': '上海市浦东新区世纪大道 100 号'},
      ),
    );

    var mutationCount = 0;
    var allowPasskey = false;
    var promptCount = 0;
    final bridge = BrowserBridgeServer(
      repository: repo,
      port: 0,
      onVaultMutated: () async => mutationCount++,
      authorizePasskey: (origin, rpId, username, _, _) async {
        expect(origin, 'https://login.github.com');
        expect(rpId, 'github.com');
        expect(username, 'octocat');
        promptCount++;
        return allowPasskey;
      },
    );
    final port = await bridge.start();
    addTearDown(bridge.stop);

    final client = HttpOverrides.runWithHttpOverrides(
      HttpClient.new,
      _LoopbackHttpOverrides(),
    );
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
      return (
        status: resp.statusCode,
        body: jsonDecode(text) as Map<String, dynamic>,
      );
    }

    // 1. 拒绝普通网页 Origin（防 CSRF / DNS Rebinding）
    final evilResp = await postJson('/v1/pair', {
      'pairingCode': '000000',
    }, origin: 'https://evil.example.com');
    expect(evilResp.status, HttpStatus.forbidden);

    // 2. 正常 X25519 配对流程
    final pairingCode = bridge.generatePairingCode();
    expect(pairingCode, matches(RegExp(r'^[0-9]{6}$')));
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
    final shared = await x25519.sharedSecretKey(
      keyPair: clientKp,
      remotePublicKey: serverPub,
    );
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
        utf8.encode(
          jsonEncode({'seq': useSeq, 'method': method, 'params': params}),
        ),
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
        SecretBox(
          rCt.sublist(0, rCt.length - 16),
          nonce: rIv,
          mac: Mac(rCt.sublist(rCt.length - 16)),
        ),
        secretKey: bridgeKey,
      );
      return (
        status: res.status,
        body: jsonDecode(utf8.decode(pt)) as Map<String, dynamic>,
      );
    }

    // 3. 严格域名匹配 + 返回银行卡与身份条目
    final matchResp = await callRpc('match', {
      'url': 'https://github.com/settings',
    });
    expect(matchResp.status, HttpStatus.ok);
    expect((matchResp.body['logins'] as List).length, 1);
    expect((matchResp.body['logins'] as List).first['username'], 'octocat');
    expect((matchResp.body['cards'] as List).length, 1);
    expect(
      (matchResp.body['cards'] as List).first['cardNumber'],
      '4242424242424242',
    );
    expect((matchResp.body['identities'] as List).length, 1);
    expect((matchResp.body['identities'] as List).first['fullName'], '张三');

    // 钓鱼域名不匹配
    final phishResp = await callRpc('match', {
      'url': 'https://evil-github.com/login',
    });
    expect((phishResp.body['logins'] as List), isEmpty);

    // 4. 重放攻击被拒绝
    final replayResp = await callRpc('status', {}, seqOverride: seq);
    expect(replayResp.status, HttpStatus.conflict);

    final generated = await callRpc('generate_password', {'length': 24});
    expect(generated.body['ok'], isTrue);
    final generatedPassword = generated.body['password'] as String;
    const bridgeAlphabet =
        'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#\$%^&*()-_=+';
    expect(generatedPassword.length, 24);
    expect(generatedPassword.split('').every(bridgeAlphabet.contains), isTrue);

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

    // 6. The desktop verifies the user, then creates and signs without exporting keys.
    final userHandle = base64UrlEncode(utf8.encode('user-octocat'))
        .replaceAll('=', '');
    final createChallenge = base64UrlEncode(List<int>.filled(32, 1))
        .replaceAll('=', '');
    final getChallenge = base64UrlEncode(List<int>.filled(32, 2))
        .replaceAll('=', '');
    final site = {'rpId': 'github.com', 'origin': 'https://login.github.com'};
    final createParams = {
      ...site,
      'deadline': DateTime.now().millisecondsSinceEpoch + 25000,
      'challenge': createChallenge,
      'userHandle': userHandle,
      'username': 'octocat',
    };
    final deniedCreate = await callRpc('passkey_create', createParams);
    expect(deniedCreate.body['error'], 'verification_failed');
    expect(promptCount, 1);
    expect(mutationCount, 2);

    final unrelated = await callRpc('passkey_create', {
      ...createParams,
      'origin': 'https://evil-github.com',
    });
    final publicSuffix = await callRpc('passkey_create', {
      ...createParams,
      'rpId': 'github.io',
      'origin': 'https://sample.github.io',
    });
    expect(unrelated.body['error'], 'invalid_passkey_params');
    expect(publicSuffix.body['error'], 'invalid_passkey_params');
    expect(promptCount, 1);

    allowPasskey = true;
    final created = await callRpc('passkey_create', createParams);
    expect(created.body['ok'], isTrue);
    final registration = created.body['credential'] as Map<String, dynamic>;
    final credId = registration['credentialId'] as String;
    Uint8List decode(dynamic value) =>
        base64Url.decode(base64Url.normalize(value as String));
    expect(
      registration.keys,
      unorderedEquals([
        'credentialId',
        'clientDataJSON',
        'authenticatorData',
        'attestationObject',
        'publicKeySpki',
        'publicKeyAlgorithm',
      ]),
    );
    expect(decode(registration['authenticatorData'])[32], 0x5d);
    expect(mutationCount, 3);

    final githubItems = repo
        .listAllItems()
        .where((e) => e.payload.title == 'GitHub')
        .toList();
    expect(githubItems.length, 1);
    expect(githubItems.first.payload.passkeys.length, 1);
    expect(githubItems.first.payload.passkeys.first.credentialId, credId);

    final pkList = await callRpc('passkey_list', site);
    expect(pkList.body['ok'], isTrue);
    final pkRows = pkList.body['passkeys'] as List;
    expect(pkRows.length, 1);
    expect(pkRows.first['credentialId'], credId);
    expect((pkRows.first as Map).containsKey('privateKeyPkcs8'), isFalse);

    final signParams = {
      ...site,
      'deadline': DateTime.now().millisecondsSinceEpoch + 25000,
      'challenge': getChallenge,
      'credentialId': credId,
    };
    for (final method in ['passkey_get_secret', 'passkey_save']) {
      final removed = await callRpc(method, signParams);
      expect(removed.body['error'], 'unknown_method');
    }
    final excluded = await callRpc('passkey_create', {
      ...createParams,
      'excludeCredentialIds': [credId],
    });
    expect(excluded.body['error'], 'invalid_state');
    expect(mutationCount, 3);

    allowPasskey = false;
    final deniedSign = await callRpc('passkey_sign', signParams);
    expect(deniedSign.body['error'], 'verification_failed');
    expect(deniedSign.body, isNot(contains('credential')));

    allowPasskey = true;
    final signed = await callRpc('passkey_sign', signParams);
    expect(signed.body['ok'], isTrue);
    final assertion = signed.body['credential'] as Map<String, dynamic>;
    expect(
      assertion.keys,
      unorderedEquals([
        'credentialId',
        'clientDataJSON',
        'authenticatorData',
        'signature',
        'userHandle',
      ]),
    );
    expect(assertion['userHandle'], userHandle);
    final clientData = decode(assertion['clientDataJSON']);
    expect(jsonDecode(utf8.decode(clientData)), {
      'type': 'webauthn.get',
      'challenge': getChallenge,
      'origin': site['origin'],
      'crossOrigin': false,
    });
    final authData = decode(assertion['authenticatorData']);
    expect(
      authData.sublist(0, 32),
      (await Sha256().hash(utf8.encode('github.com'))).bytes,
    );
    expect(authData[32], 0x1d);
    expect(
      await verifyEs256Assertion(
        spkiDer: decode(registration['publicKeySpki']),
        authData: authData,
        clientData: clientData,
        signatureDer: decode(assertion['signature']),
      ),
      isTrue,
    );
    expect(promptCount, 5);

    repo.lock();
    final lockedList = await callRpc('passkey_list', site);
    expect(lockedList.body['locked'], isTrue);
    expect((lockedList.body['passkeys'] as List), isEmpty);
    final lockedSecret = await callRpc('passkey_sign', signParams);
    expect(lockedSecret.body['ok'], isFalse);
    expect(lockedSecret.body['error'], 'vault_locked');
  });
}
