import assert from 'node:assert/strict';
import test from 'node:test';
import { createSyncServer } from '../src/server.mjs';

test('Sync server supports incremental pull and returns HTTP 409 on stale base_revision push', async () => {
  const server = createSyncServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    const push1 = await fetch(`${base}/api/v1/sync/push`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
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
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        base_revision: 0,
        entities: [{ id: 'item-1', ciphertext: 'OLD_OVERWRITE' }],
      }),
    });
    assert.equal(stalePush.status, 409);

    const pull = await fetch(`${base}/api/v1/sync/pull?since_revision=0`);
    assert.equal(pull.status, 200);
    const pullJson = await pull.json();
    assert.equal(pullJson.revision, 1);
    assert.equal(pullJson.entities.length, 1);
    assert.equal(pullJson.entities[0].ciphertext, 'AEAD_CIPHER_V1');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
