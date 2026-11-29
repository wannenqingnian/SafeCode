import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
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
