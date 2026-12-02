import assert from 'node:assert/strict';
import { generateKeyPairSync, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import test from 'node:test';
import { classifyField, decideCredentialAction, parseCardExpiry } from '../autofill_core.js';
import { callBridgeRpc, pairWithDesktop } from '../bridge_client.js';
import { decryptJson, encryptJson, generateSecurePassword } from '../crypto.js';
import { matchCredentialUrl } from '../domain.js';
import { isValidRpIdForOrigin } from '../webauthn_core.js';
import {
  argon2id,
  evaluate_password_strength,
  hkdf_sha256,
  initSync,
  open_auto_backup_v2,
  open_encrypted_backup,
  parse_kdbx_header,
  seal_auto_backup_v2,
  seal_encrypted_backup,
  sign_es256,
} from '../wasm/safecode_wasm.js';

initSync({ module: readFileSync(new URL('../wasm/safecode_wasm_bg.wasm', import.meta.url)) });

test('WA[已脱敏] encrypted backup round-trips and authenticates the password', () => {
  const snapshot = new TextEncoder().encode(
    '{"version":3,"vaults":[],"folders":[],"items":[]}',
  );
  const password = new TextEncoder().encode('Synthetic backup password');
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const envelope = seal_encrypted_backup(
    snapshot,
    password,
    1024,
    1,
    1,
    salt,
    false,
  );
  const parsed = JSON.parse(new TextDecoder().decode(envelope));
  assert.equal(parsed.magic, 'SAFECODE_BAK');
  assert.equal(parsed.version, 3);
  assert.deepEqual(open_encrypted_backup(envelope, password, false), snapshot);
  assert.throws(
    () => open_encrypted_backup(
      envelope,
      new TextEncoder().encode('Incorrect backup password'),
      false,
    ),
    /authentication_failed/,
  );
});

test('WA[已脱敏] v2 automatic backup derives and opens the same key envelope', () => {
  const encoder = new TextEncoder();
  const snapshot = encoder.encode(
    '{"version":3,"vaults":[],"folders":[],"items":[]}',
  );
  const password = encoder.encode('Synthetic automatic password');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const argon = argon2id(password, salt, 1024, 1, 1);
  const empty = new Uint8Array();
  const master = hkdf_sha256(
    argon,
    empty,
    encoder.encode('safecode-v2-master'),
  );
  const mek = hkdf_sha256(
    master,
    empty,
    encoder.encode('safecode-v2-mek'),
  );
  const backupKey = hkdf_sha256(
    mek,
    encoder.encode('safecode:autobackup-salt:v1'),
    encoder.encode('safecode:autobackup-key:v2'),
  );
  const kdf = JSON.stringify({
    algo: 'argon2id',
    memoryKiB: 1024,
    iterations: 1,
    parallelism: 1,
    salt: Buffer.from(salt).toString('base64'),
  });
  const envelope = seal_auto_backup_v2(
    snapshot,
    backupKey,
    encoder.encode(kdf),
  );
  argon.fill(0);
  master.fill(0);
  mek.fill(0);
  backupKey.fill(0);
  const parsed = JSON.parse(new TextDecoder().decode(envelope));
  assert.equal(parsed.magic, 'SAFECODE_AUTOBACKUP_V2');
  assert.deepEqual(open_auto_backup_v2(envelope, password, false), snapshot);
  assert.throws(
    () => open_auto_backup_v2(
      envelope,
      encoder.encode('Incorrect automatic password'),
      false,
    ),
    /authentication_failed/,
  );
});

test('WASM parses KeePass header ranges without reading payload bytes', () => {
  const file = Uint8Array.of(3, 217, 162, 154, 103, 251, 75, 181, 1, 0, 3, 0,
    4, 2, 0, 10, 20, 0, 0, 0, 255);
  const header = JSON.parse(new TextDecoder().decode(parse_kdbx_header(file)));
  assert.deepEqual(header, { major: 3, minor: 1, end: 20, fields: { 4: [15, 2] }, kdf: null });
  assert.throws(() => parse_kdbx_header(file.subarray(0, 19)), /invalid_kdbx_header/);
});

test('WASM ES256 accepts a standard PKCS#8 key and emits a verifiable DER signature', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const pkcs8 = privateKey.export({ type: 'pkcs8', format: 'der' });
  const message = Buffer.from('synthetic assertion');
  try {
    const signature = sign_es256(pkcs8, message);
    assert.equal(verify('sha256', message, publicKey, signature), true);
    assert.equal(verify('sha256', Buffer.from('different challenge'), publicKey, signature), false);
  } finally {
    pkcs8.fill(0);
  }
});

test('WASM exposes password strength scores and feedback flags', () => {
  const result = evaluate_password_strength(Uint16Array.of(0x5bc6));
  try {
    assert.equal(result.score, 4);
    assert.equal(result.entropy_bits, 3.8);
    assert.equal(result.feedback, 14);
  } finally {
    result.free();
  }
});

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

test('Rust vault reads legacy Web Crypto boxes and writes compatible ciphertext', async () => {
  const password = 'Synthetic master 密码';
  const items = [{ title: 'Synthetic fixture', password: 'example' }];
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const saltKey = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 200000, hash: 'SHA-256' },
    saltKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
  const legacy = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(items)),
  );
  assert.deepEqual(await decryptJson({
    v: 1, salt: Buffer.from(salt).toString('base64'), iv: Buffer.from(iv).toString('base64'),
    ct: Buffer.from(legacy).toString('base64'),
  }, password), items);

  const { deriveAesKey, encryptJsonWithKey } = await import('../crypto.js');
  const written = await encryptJsonWithKey(items, await deriveAesKey(password, salt), salt);
  const decoded = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: Buffer.from(written.iv, 'base64') },
    key, Buffer.from(written.ct, 'base64'),
  );
  assert.deepEqual(JSON.parse(new TextDecoder().decode(decoded)), items);
});

test('Rust AES-256-GCM round-trip and wrong-password rejection', async () => {
  const box = await encryptJson([{ title: 'Bank', password: 'Secret#123' }], 'Master#2026');
  assert.equal(JSON.stringify(box).includes('Secret#123'), false);
  const plain = await decryptJson(box, 'Master#2026');
  assert.equal(plain[0].password, 'Secret#123');
  await assert.rejects(() => decryptJson(box, 'WrongPassword'));
});

test('WASM password generator uses the extension alphabet and bounds length', async () => {
  const password = await generateSecurePassword(128);
  assert.match(password, /^[A-Za-z2-9!@#$%^&*()_=+\-]{128}$/);
  assert.doesNotMatch(password, /[IOl]/);
  await assert.rejects(generateSecurePassword(129), RangeError);
});

test('Filling rechecks current document and lock, while quick unlock stays in session memory', async (t) => {
  function storage() {
    const values = {};
    return {
      values,
      setAccessLevel: async ({ accessLevel }) => assert.equal(accessLevel, 'TRUSTED_CONTEXTS'),
      get: async (key) => ({ [key]: values[key] }),
      set: async (entries) => Object.assign(values, structuredClone(entries)),
      remove: async (key) => delete values[key],
    };
  }
  let receive;
  let alarm;
  let install;
  let documentId = 'doc-a';
  let removedLegacy;
  const origin = 'https://example.invalid';
  const popup = { id: 'test-extension', url: 'chrome-extension://test-extension/popup.html' };
  const page = { id: popup.id, url: origin, tab: { id: 1 }, frameId: 0, documentId };
  const local = storage();
  const session = storage();
  const desktopKeyBytes = crypto.getRandomValues(new Uint8Array(32));
  const desktopKey = await crypto.subtle.importKey(
    'raw', desktopKeyBytes, 'AES-GCM', false, ['encrypt'],
  );
  let desktopLocked = false;
  t.mock.method(globalThis, 'fetch', async () => {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const response = {
      ok: true,
      locked: desktopLocked,
      logins: [],
      cards: desktopLocked ? [] : [{
        id: 'test-card', title: 'Desktop card', cardNumber: '12345678', cvv: '123',
      }],
      identities: desktopLocked ? [] : [{
        id: 'test-identity', title: 'Desktop identity', idNumber: 'example-id',
      }],
    };
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv }, desktopKey, new TextEncoder().encode(JSON.stringify(response)),
    );
    return Response.json({
      ok: true,
      iv: Buffer.from(iv).toString('base64'),
      ct: Buffer.from(ct).toString('base64'),
    });
  });
  globalThis.indexedDB = {
    deleteDatabase(name) {
      removedLegacy = name;
      const request = {};
      queueMicrotask(() => request.onsuccess());
      return request;
    },
  };
  globalThis.chrome = {
    storage: { local, session },
    runtime: {
      id: popup.id,
      getURL: (path) => 'chrome-extension://test-extension/' + path,
      onMessage: { addListener: (fn) => receive = fn },
      onInstalled: { addListener: (fn) => install = fn },
    },
    webNavigation: { getFrame: async () => ({ documentId, url: origin }) },
    alarms: {
      create: async () => {},
      onAlarm: { addListener: (fn) => alarm = fn },
    },
  };
  t.after(() => {
    delete globalThis.chrome;
    delete globalThis.indexedDB;
  });
  await import('../background.js');
  install();
  assert.equal(removedLegacy, 'safecode-quick-unlock');
  const message = (msg, sender = popup) => new Promise((resolve) => {
    assert.equal(receive(msg, sender, resolve), true);
  });

  const password = 'test-master-only';
  assert.equal((await message({ type: 'UNLOCK_OR_INIT', password })).ok, true);
  assert.equal((await message({ type: 'SET_QUICK_UNLOCK', enabled: true })).armed, true);
  assert.equal(local.values.quickUnlockRecord, undefined);
  assert.ok(session.values.quickUnlockRecord);

  await message({ type: 'ADD_ITEM', item: {
    kind: 'login', url: origin, title: 'Example', username: 'example', password: 'test-fill-value',
  } });
  const candidates = await message({ type: 'CONTENT_QUERY_MATCHES' }, page);
  assert.deepEqual(Object.keys(candidates.logins[0]).sort(), ['id', 'title', 'username']);
  const selection = (suggestions) => ({
    type: 'CONTENT_RESOLVE_FILL', kind: 'login',
    id: suggestions.logins[0].id, source: suggestions.source, generation: suggestions.generation,
  });
  const fill = selection(candidates);
  assert.equal((await message(fill, page)).item.password, 'test-fill-value');
  documentId = 'doc-b';
  assert.deepEqual(await message(fill, page), { ok: false });
  documentId = page.documentId;

  alarm({ name: 'safecode_idle_lock' });
  assert.deepEqual(await message(fill, page), { ok: false });
  assert.equal((await message({ type: 'QUICK_UNLOCK', prefix: 'test' })).ok, true);
  assert.deepEqual(await message(fill, page), { ok: false });
  const popupCandidates = await message({ type: 'MATCH_FOR_URL', url: origin });
  assert.equal(popupCandidates.logins[0].password, undefined);
  assert.equal((await message(selection(popupCandidates), page)).ok, true);

  await message({ type: 'LOCK' });
  for (let i = 0; i < 3; i++) {
    assert.equal((await message({ type: 'QUICK_UNLOCK', prefix: 'nope' })).ok, false);
  }
  assert.equal(session.values.quickUnlockRecord, undefined);
  assert.equal((await message({ type: 'QUICK_UNLOCK', prefix: 'test' })).ok, false);
  await message({ type: 'UNLOCK_OR_INIT', password });
  assert.ok(session.values.quickUnlockRecord);
  await message({ type: 'LOCK' });
  // Chrome clears storage.session when the browser restarts.
  await session.remove('quickUnlockRecord');
  assert.equal((await message({ type: 'QUICK_UNLOCK', prefix: 'test' })).ok, false);

  await local.set({ desktopBridgeSession: {
    clientId: 'test-bridge', bridgeKeyB64: Buffer.from(desktopKeyBytes).toString('base64'), seq: 0,
  } });
  const desktop = await message({ type: 'CONTENT_QUERY_MATCHES' }, page);
  assert.equal(desktop.source, 'desktop');
  assert.deepEqual(desktop.cards[0], { id: 'test-card', title: 'Desktop card', tail: '5678' });
  assert.deepEqual(desktop.identities[0], { id: 'test-identity', title: 'Desktop identity' });
  const card = {
    type: 'CONTENT_RESOLVE_FILL', kind: 'card', id: 'test-card',
    source: desktop.source, generation: desktop.generation,
  };
  assert.equal((await message(card, page)).item.cvv, '123');
  desktopLocked = true;
  assert.deepEqual(await message(card, page), { ok: false });
  desktopLocked = false;
  await message({ type: 'UNPAIR_DESKTOP' });
  assert.deepEqual(await message(card, page), { ok: false });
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

test('Bridge client rejects a low-order X25519 peer key', async () => {
  await assert.rejects(pairWithDesktop({
    pairingCode: '123456',
    fetchImpl: async () => ({
      ok: true,
      json: async () => ({ ok: true, serverPublicKey: Buffer.alloc(32).toString('base64') }),
    }),
  }), /invalid_input/);
});

test('Rust/WASM bridge interoperates with Web Crypto for X25519 pairing and encrypted RPC', async () => {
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

test('WebAuthn RP ID validator enforces HTTPS origin and domain suffix rules', () => {
  assert.equal(isValidRpIdForOrigin('github.com', 'https://github.com/login'), true);
  assert.equal(isValidRpIdForOrigin('github.com', 'https://auth.github.com/passkey'), true);
  assert.equal(isValidRpIdForOrigin('github.com', 'http://github.com/login'), false);
  assert.equal(isValidRpIdForOrigin('github.com', 'https://evil-github.com/login'), false);
  assert.equal(isValidRpIdForOrigin('com', 'https://github.com'), false);
});
