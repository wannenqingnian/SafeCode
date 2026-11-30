import assert from 'node:assert/strict';
import test from 'node:test';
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

test('Upgrade retains the stored revision and requires devices to enroll again', async () => {
  const root = await mkdtemp(join(tmpdir(), 'safecode-auth-'));
  const dataFile = join(root, 'state.json');
  const oldToken = 'B'.repeat(32);
  await writeFile(dataFile, JSON.stringify({
    revision: 3,
    entities: [],
    devices: [{ token: oldToken }],
    authHash: 'legacy',
  }));
  const enrollmentKey = 'fixture-key-for-upgrade';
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
