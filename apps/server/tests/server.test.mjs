import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createSyncServer } from '../src/server.mjs';

test('Sync server requires registered devices and preserves revision checks', async () => {
  const enrollmentKey = 'local-test-enrollment-key';
  const server = createSyncServer({ enrollmentKey });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    const register = (authKey) => fetch(`${base}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ authKey }),
    });
    assert.equal((await register('incorrect')).status, 401);
    assert.equal((await register('x'.repeat(8192))).status, 413);
    assert.equal((await fetch(`${base}/api/v1/sync/pull`)).status, 401);
    assert.equal((await fetch(`${base}/api/v1/sync/push`, { method: 'POST' })).status, 401);
    assert.equal((await fetch(`${base}/api/v1/devices`, {
      headers: { Authorization: 'Bearer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' },
    })).status, 401);

    const registered = await register(enrollmentKey);
    assert.equal(registered.status, 201);
    const authorization = { Authorization: `Bearer ${(await registered.json()).token}` };
    assert.equal((await fetch(`${base}/api/v1/devices`, { headers: authorization })).status, 200);

    const push1 = await fetch(`${base}/api/v1/sync/push`, {
      method: 'POST',
      headers: { ...authorization, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        base_revision: 0,
        entities: [{ id: 'item-1', ciphertext: 'AEAD_CIPHER_V1' }],
      }),
    });
    assert.equal(push1.status, 200);
    const p1Json = await push1.json();
    assert.equal(p1Json.revision, 1);

    // 旧设备尝试以 base_revision: 0 推送 -> 必须返回 409 冲突
    const stalePush = await fetch(`${base}/api/v1/sync/push`, {
      method: 'POST',
      headers: { ...authorization, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        base_revision: 0,
        entities: [{ id: 'item-1', ciphertext: 'OLD_OVERWRITE' }],
      }),
    });
    assert.equal(stalePush.status, 409);

    const pull = await fetch(`${base}/api/v1/sync/pull?since_revision=0`, { headers: authorization });
    assert.equal(pull.status, 200);
    const pullJson = await pull.json();
    assert.equal(pullJson.revision, 1);
    assert.equal(pullJson.entities.length, 1);
    assert.equal(pullJson.entities[0].ciphertext, 'AEAD_CIPHER_V1');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('Device revocation persists across restart; surviving tokens expire independently', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'safecode-device-lifetime-'));
  const dataFile = join(root, 'state.json');
  const enrollmentKey = 'fixture-device-lifetime-enrollment-key';
  const admin = { 'X-SafeCode-Enrollment-Key': enrollmentKey };
  let timestamp = Date.UTC(2026, 11, 1);
  let server;
  t.after(async () => {
    if (server?.listening) await new Promise((resolve) => server.close(resolve));
    await rm(root, { recursive: true, force: true });
  });
  async function start() {
    server = createSyncServer({ dataFile, enrollmentKey, now: () => timestamp });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return 'http://127.0.0.1:' + server.address().port;
  }
  let base = await start();
  async function register(deviceName) {
    const response = await fetch(base + '/api/v1/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ authKey: enrollmentKey, deviceName }),
    });
    assert.equal(response.status, 201);
    return response.json();
  }

  const first = await register('First device');
  timestamp += 1000;
  const second = await register('Second device');
  const authorization = ({ token }) => ({ Authorization: 'Bearer ' + token });
  const revokeUrl = () => base + '/api/v1/devices/' + first.deviceId;
  const pull = (device) => fetch(base + '/api/v1/sync/pull', { headers: authorization(device) });
  const push = (headers, base_revision) => fetch(base + '/api/v1/sync/push', {
    method: 'POST',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ base_revision, entities: [{ id: 'item-1', ciphertext: 'test-cipher' }] }),
  });

  assert.equal(Date.parse(first.expiresAt), Date.UTC(2026, 11, 31));
  assert.equal((await push(authorization(second), 0)).status, 200);
  assert.equal((await fetch(revokeUrl(), { method: 'DELETE', headers: authorization(second) })).status, 401);
  assert.equal((await fetch(revokeUrl(), { method: 'DELETE', headers: admin })).status, 200);
  await new Promise((resolve) => server.close(resolve));
  base = await start();

  assert.equal((await pull(first)).status, 401);
  assert.equal((await push(authorization(first), 1)).status, 401);
  const stillActive = await pull(second);
  assert.equal(stillActive.status, 200);
  assert.equal((await stillActive.json()).revision, 1);
  const devices = await fetch(base + '/api/v1/devices', { headers: admin });
  assert.deepEqual((await devices.json()).devices.map((d) => d.id), [second.deviceId]);

  timestamp = Date.parse(second.expiresAt);
  assert.equal((await pull(second)).status, 401);
  assert.equal((await push(authorization(second), 1)).status, 401);
  const renewed = await register('Reenrolled second device');
  const afterRenewal = await pull(renewed);
  assert.equal(afterRenewal.status, 200);
  assert.equal((await afterRenewal.json()).revision, 1);
});

test('Upgrade retains the stored revision and requires devices to enroll again', async () => {
  const root = await mkdtemp(join(tmpdir(), 'safecode-auth-'));
  const dataFile = join(root, 'state.json');
  const oldToken = 'B'.repeat(32);
  const enrollmentKey = 'fixture-key-for-upgrade';
  const digest = (value) => createHash('sha256').update(value).digest('hex');
  await writeFile(dataFile, JSON.stringify({
    revision: 3,
    entities: [],
    devices: [{ tokenHash: digest(oldToken) }],
    enrollmentHash: digest(enrollmentKey),
  }));
  const server = createSyncServer({ dataFile, enrollmentKey });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    assert.equal((await fetch(`${base}/api/v1/devices`, {
      headers: { Authorization: `Bearer ${oldToken}` },
    })).status, 401);
    const registered = await fetch(`${base}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ authKey: enrollmentKey }),
    });
    assert.equal(registered.status, 201);
    assert.equal((await registered.json()).revision, 3);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await rm(root, { recursive: true, force: true });
  }
});

test('A damaged or missing primary cannot overwrite a persisted vault', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'safecode-corruption-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const dataFile = join(root, 'vault.json');
  const backup = JSON.stringify({ revision: 7, entities: [{ id: 'saved' }], devices: [] });
  await writeFile(`${dataFile}.bak`, backup);
  assert.throws(() => createSyncServer({ dataFile }), /Cannot open vault storage/);
  for (const damaged of ['{"revision":7,', '{"revision":7,"entities":null}']) {
    await writeFile(dataFile, damaged);
    assert.throws(() => createSyncServer({ dataFile }), /Cannot open vault storage/);
    assert.equal(await readFile(dataFile, 'utf8'), damaged);
    assert.equal(await readFile(`${dataFile}.bak`, 'utf8'), backup);
  }
});

test('Persisted revisions survive restart and failed replacement stops writes', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'safecode-snapshot-'));
  const dataFile = join(root, 'vault.json');
  const enrollmentKey = 'fixture-key-for-snapshots';
  let server;
  t.after(async () => {
    if (server?.listening) await new Promise((resolve) => server.close(resolve));
    await rm(root, { recursive: true, force: true });
  });
  async function start() {
    server = createSyncServer({ enrollmentKey, dataFile });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return `http://127.0.0.1:${server.address().port}`;
  }
  let base = await start();
  const registered = await fetch(`${base}/api/v1/auth/register`, {
    method: 'POST',
    body: JSON.stringify({ authKey: enrollmentKey }),
  });
  assert.equal(registered.status, 201);
  const headers = { Authorization: `Bearer ${(await registered.json()).token}` };
  function push(baseRevision) {
    return fetch(`${base}/api/v1/sync/push`, {
      method: 'POST', headers,
      body: JSON.stringify({ base_revision: baseRevision, entities: [{ id: 'item-1' }] }),
    });
  }
  assert.equal((await push(0)).status, 200);
  assert.equal((await push(1)).status, 200);
  const committed = await readFile(dataFile, 'utf8');
  assert.equal(JSON.parse(committed).revision, 2);
  assert.equal(JSON.parse(await readFile(`${dataFile}.bak`, 'utf8')).revision, 1);
  await new Promise((resolve) => server.close(resolve));
  base = await start();
  const pulled = await fetch(`${base}/api/v1/sync/pull`, { headers });
  assert.equal(pulled.status, 200);
  assert.deepEqual(await pulled.json(), {
    revision: 2,
    entities: [{ id: 'item-1', revision: 2 }],
  });

  // Force the backup replacement to fail before the acknowledged primary is touched.
  await rm(`${dataFile}.bak`);
  await mkdir(`${dataFile}.bak`);
  const failed = await push(2);
  assert.equal(failed.status, 503);
  assert.equal((await failed.json()).error, 'storage_unavailable');
  assert.equal((await fetch(`${base}/health`)).status, 503);
  assert.equal(await readFile(dataFile, 'utf8'), committed);
  assert.deepEqual((await readdir(root)).sort(), ['vault.json', 'vault.json.bak']);
});
