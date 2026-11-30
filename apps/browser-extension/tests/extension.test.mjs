import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { classifyField, decideCredentialAction, parseCardExpiry } from '../autofill_core.js';
import { callBridgeRpc, pairWithDesktop } from '../bridge_client.js';
import { decryptJson, encryptJson, generateSecurePassword } from '../crypto.js';
import { matchCredentialUrl } from '../domain.js';
import { sealQuickUnlock, openQuickUnlock } from '../quick_storage.js';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  createSyncablePasskey,
  isValidRpIdForOrigin,
  signPasskeyAssertion,
} from '../webauthn_core.js';

test('Anti-phishing URL matcher requires the exact HTTPS origin', () => {
  assert.equal(
    matchCredentialUrl('https://github.com/login', 'https://github.com').matched,
    true
  );
  assert.equal(
    matchCredentialUrl('http://github.com/login', 'https://github.com').matched,
    false
  );
  assert.equal(
    matchCredentialUrl('https://evil-github.com/login', 'https://github.com').matched,
    false
  );
  assert.equal(
    matchCredentialUrl('https://accounts.google.com', 'https://mail.google.com').matched,
    false
  );
  assert.equal(matchCredentialUrl('https://github.com:8443', 'github.com').matched, false);
  assert.equal(matchCredentialUrl('https://github.com', 'https://user@github.com').matched, false);
  assert.equal(matchCredentialUrl('https://github.com:443', 'github.com').matched, true);
});

test('Web Crypto AES-256-GCM encrypt/decrypt round-trip and wrong-password rejection', async () => {
  const pwd = generateSecurePassword(20);
  assert.equal(pwd.length, 20);
  const box = await encryptJson([{ title: 'Bank', password: 'Secret#123' }], 'Master#2026');
  assert.equal(JSON.stringify(box).includes('Secret#123'), false);
  const plain = await decryptJson(box, 'Master#2026');
  assert.equal(plain[0].password, 'Secret#123');
  await assert.rejects(() => decryptJson(box, 'WrongPassword'));
});

test('Quick unlock data stays encrypted through a browser key round trip', async () => {
  const key = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
  const record = { prefix: ['a', 'b', 'c', 'd'], attempts: 1 };
  const sealed = await sealQuickUnlock(key, record);
  assert.deepEqual(await openQuickUnlock(structuredClone(key), structuredClone(sealed)), record);
  await assert.rejects(crypto.subtle.exportKey('raw', key));
});

test('Field classifier detects login, bank card, identity fields and rejects search/chat/captcha', () => {
  assert.deepEqual(classifyField({ type: 'password', autocomplete: 'current-password' }), {
    category: 'login',
    field: 'password',
  });
  assert.deepEqual(classifyField({ type: 'password', autocomplete: 'new-password' }), {
    category: 'login',
    field: 'new-password',
  });
  assert.deepEqual(classifyField({ type: 'text', name: 'username' }), {
    category: 'login',
    field: 'username',
  });
  assert.deepEqual(classifyField({ type: 'text', autocomplete: 'cc-number' }), {
    category: 'card',
    field: 'cc-number',
  });
  assert.deepEqual(classifyField({ type: 'text', autocomplete: 'cc-csc' }), {
    category: 'card',
    field: 'cc-csc',
  });
  assert.deepEqual(classifyField({ type: 'text', autocomplete: 'cc-exp' }), {
    category: 'card',
    field: 'cc-exp',
  });
  assert.deepEqual(classifyField({ type: 'text', autocomplete: 'name' }), {
    category: 'identity',
    field: 'id-name',
  });
  assert.deepEqual(classifyField({ type: 'text', autocomplete: 'street-address' }), {
    category: 'identity',
    field: 'id-address',
  });
  // 非凭据字段必须忽略
  assert.equal(classifyField({ type: 'search', name: 'q' }).category, 'ignored');
  assert.equal(classifyField({ type: 'text', placeholder: '输入搜索关键词' }).category, 'ignored');
  assert.equal(classifyField({ type: 'text', name: 'sms_captcha' }).category, 'ignored');
  assert.equal(classifyField({ tagName: 'textarea', placeholder: '发送聊天消息' }).category, 'ignored');
});

test('Card expiry parser handles MM/YY, MM/YYYY, and YYYY-MM', () => {
  assert.deepEqual(parseCardExpiry('8/29'), {
    month: '08',
    year2: '29',
    year4: '2029',
    formatted: '08/29',
  });
  assert.deepEqual(parseCardExpiry('2030-11'), {
    month: '11',
    year2: '30',
    year4: '2030',
    formatted: '11/30',
  });
});

test('Credential action detector distinguishes save, update, and unchanged password', () => {
  const existing = [{ id: 'item-1', title: 'GitHub', username: 'octocat', password: 'OldPassword!1' }];
  // 密码未变不提示
  assert.equal(
    decideCredentialAction(
      { url: 'https://github.com/login', username: 'octocat', password: 'OldPassword!1' },
      existing
    ).action,
    'none'
  );
  // 同账号密码变化 -> 提示更新
  const update = decideCredentialAction(
    { url: 'https://github.com/login', username: 'octocat', password: 'NewPassword!2' },
    existing
  );
  assert.equal(update.action, 'update');
  assert.equal(update.id, 'item-1');
  // 新账号 -> 提示保存
  const save = decideCredentialAction(
    { url: 'https://github.com/login', username: 'newuser', password: 'BrandNew!3' },
    existing
  );
  assert.equal(save.action, 'save');
});

test('Bridge client completes ECDH P-256 + HKDF-SHA256 + AES-256-GCM pairing and encrypted RPC', async () => {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const pairingCode = '482915';
  let serverKey = null;
  let lastSeq = 0;

  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    res.setHeader('Content-Type', 'application/json');

    if (req.url === '/v1/pair') {
      assert.equal(body.pairingCode, pairingCode);
      const clientPubRaw = Uint8Array.from(Buffer.from(body.clientPublicKey, 'base64'));
      const clientPub = await crypto.subtle.importKey(
        'raw',
        clientPubRaw,
        { name: 'X25519' },
        false,
        []
      );
      const serverKp = await crypto.subtle.generateKey(
        { name: 'X25519' },
        true,
        ['deriveBits']
      );
      const shared = await crypto.subtle.deriveBits(
        { name: 'X25519', public: clientPub },
        serverKp.privateKey,
        256
      );
      const hkdf = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
      serverKey = await crypto.subtle.deriveKey(
        {
          name: 'HKDF',
          hash: 'SHA-256',
          salt: enc.encode(pairingCode),
          info: enc.encode('safecode-bridge-v1'),
        },
        hkdf,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
      const serverPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', serverKp.publicKey));
      res.end(
        JSON.stringify({
          ok: true,
          clientId: body.clientId,
          serverPublicKey: Buffer.from(serverPubRaw).toString('base64'),
        })
      );
      return;
    }

    if (req.url === '/v1/rpc') {
      const iv = Uint8Array.from(Buffer.from(body.iv, 'base64'));
      const ct = Uint8Array.from(Buffer.from(body.ct, 'base64'));
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, serverKey, ct);
      const rpc = JSON.parse(dec.decode(pt));
      assert.ok(rpc.seq > lastSeq);
      lastSeq = rpc.seq;
      const respIv = crypto.getRandomValues(new Uint8Array(12));
      const respCt = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv: respIv },
          serverKey,
          enc.encode(JSON.stringify({ ok: true, echo: rpc.method, unlocked: true }))
        )
      );
      res.end(
        JSON.stringify({
          ok: true,
          iv: Buffer.from(respIv).toString('base64'),
          ct: Buffer.from(respCt).toString('base64'),
        })
      );
    }
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    const session = await pairWithDesktop({
      baseUrl: `http://127.0.0.1:${port}`,
      pairingCode,
      clientName: 'Test Extension',
    });
    const rpcRes = await callBridgeRpc(session, 'status', {});
    assert.deepEqual(rpcRes, { ok: true, echo: 'status', unlocked: true });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

function derToP1363(der) {
  let offset = 0;
  assert.equal(der[offset++], 0x30);
  offset++; // seq len
  assert.equal(der[offset++], 0x02);
  const rLen = der[offset++];
  let r = der.subarray(offset, offset + rLen);
  offset += rLen;
  assert.equal(der[offset++], 0x02);
  const sLen = der[offset++];
  let s = der.subarray(offset, offset + sLen);
  while (r.length > 32 && r[0] === 0) r = r.subarray(1);
  while (s.length > 32 && s[0] === 0) s = s.subarray(1);
  const out = new Uint8Array(64);
  out.set(r, 32 - r.length);
  out.set(s, 64 - s.length);
  return out;
}

test('WebAuthn RP ID validator enforces HTTPS origin and domain suffix rules', () => {
  assert.equal(isValidRpIdForOrigin('github.com', 'https://github.com/login'), true);
  assert.equal(isValidRpIdForOrigin('github.com', 'https://auth.github.com/passkey'), true);
  assert.equal(isValidRpIdForOrigin('github.com', 'http://github.com/login'), false);
  assert.equal(isValidRpIdForOrigin('github.com', 'https://evil-github.com/login'), false);
  assert.equal(isValidRpIdForOrigin('com', 'https://github.com'), false);
});

test('WebAuthn syncable passkey creation and assertion sign/verify round-trip', async () => {
  const challenge = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const userHandle = bytesToBase64Url(new TextEncoder().encode('uid-42'));

  const created = await createSyncablePasskey({
    rpId: 'github.com',
    origin: 'https://github.com',
    challengeB64Url: challenge,
    userHandleB64Url: userHandle,
    username: 'octocat',
  });

  // 字节格式与 Android PasskeyStore.kt 完全兼容
  const credIdBytes = base64UrlToBytes(created.credentialId);
  const pkcs8Bytes = base64UrlToBytes(created.privateKeyPkcs8);
  const authDataCreate = base64UrlToBytes(created.authenticatorData);
  assert.equal(credIdBytes.length, 32);
  assert.ok(pkcs8Bytes.length >= 64 && pkcs8Bytes.length <= 190);
  // flags: UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10) | AT(0x40) = 0x5D
  assert.equal(authDataCreate[32], 0x5d);

  // 执行断言签名并用创建时导出的 SPKI 公钥真实密码学验签
  const getChallenge = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const assertion = await signPasskeyAssertion({
    rpId: 'github.com',
    origin: 'https://github.com',
    challengeB64Url: getChallenge,
    credentialId: created.credentialId,
    userHandle,
    privateKeyPkcs8: created.privateKeyPkcs8,
  });

  const authDataGet = base64UrlToBytes(assertion.authenticatorData);
  assert.equal(authDataGet[32], 0x1d); // UP | UV | BE | BS
  const clientDataBytes = base64UrlToBytes(assertion.clientDataJSON);
  const clientDataJson = JSON.parse(new TextDecoder().decode(clientDataBytes));
  assert.equal(clientDataJson.type, 'webauthn.get');
  assert.equal(clientDataJson.challenge, getChallenge);
  assert.equal(clientDataJson.origin, 'https://github.com');

  const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataBytes));
  const signedBytes = new Uint8Array(authDataGet.length + clientDataHash.length);
  signedBytes.set(authDataGet, 0);
  signedBytes.set(clientDataHash, authDataGet.length);

  const pubKey = await crypto.subtle.importKey(
    'spki',
    base64UrlToBytes(created.publicKeySpki),
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  );
  const p1363Sig = derToP1363(base64UrlToBytes(assertion.signature));
  const verified = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    pubKey,
    p1363Sig,
    signedBytes
  );
  assert.equal(verified, true);
});
