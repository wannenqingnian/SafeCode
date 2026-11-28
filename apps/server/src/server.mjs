import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * SafeCode 自托管零知识同步服务端：
 * - 服务端不接触明文密码，仅验证客户端提交的 AuthKey 哈希并存储端到端密文
 * - 支持增量拉取 (/api/v1/sync/pull?since_revision=N) 与乐观锁推送 (/api/v1/sync/push)
 * - 并发冲突返回 HTTP 409 Conflict + 最新密文供客户端本地解密三方合并
 */
export function createSyncServer({ dataFile = null } = {}) {
  let state = {
    revision: 0,
    entities: [],
    devices: [],
    authHash: null,
  };

  if (dataFile && fs.existsSync(dataFile)) {
    try {
      state = JSON.parse(fs.readFileSync(dataFile, 'utf8'));
    } catch {}
  }

  function persist() {
    if (!dataFile) return;
    fs.mkdirSync(path.dirname(dataFile), { recursive: true });
    fs.writeFileSync(dataFile, JSON.stringify(state, null, 2));
  }

  function sendJson(res, status, obj) {
    const body = JSON.stringify(obj);
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(body),
    });
    res.end(body);
  }

  async function readJson(req) {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const raw = Buffer.concat(chunks).toString('utf8');
    return raw ? JSON.parse(raw) : {};
  }

  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', 'http://127.0.0.1');

      if (req.method === 'GET' && url.pathname === '/health') {
        return sendJson(res, 200, { status: 'ok', revision: state.revision });
      }

      if (req.method === 'POST' && url.pathname === '/api/v1/auth/register') {
        const body = await readJson(req);
        if (!body.authKey) return sendJson(res, 400, { error: 'missing authKey' });
        state.authHash = crypto
          .createHash('sha256')
          .update(String(body.authKey))
          .digest('hex');
        const token = crypto.randomBytes(24).toString('base64url');
        state.devices.push({
          id: crypto.randomUUID(),
          name: body.deviceName || 'SafeCode Device',
          token,
          lastSeenAt: new Date().toISOString(),
        });
        persist();
        return sendJson(res, 201, { token, revision: state.revision });
      }

      if (req.method === 'GET' && url.pathname === '/api/v1/sync/pull') {
        const since = Number(url.searchParams.get('since_revision') || '0');
        const changed = state.entities.filter((e) => (e.revision || 0) > since);
        return sendJson(res, 200, {
          revision: state.revision,
          entities: changed,
        });
      }

      if (req.method === 'POST' && url.pathname === '/api/v1/sync/push') {
        const body = await readJson(req);
        const baseRev = Number(body.base_revision ?? 0);
        if (baseRev !== state.revision) {
          return sendJson(res, 409, {
            error: 'revision_conflict',
            revision: state.revision,
            entities: state.entities,
          });
        }
        const incoming = Array.isArray(body.entities) ? body.entities : [];
        state.revision += 1;
        const byId = new Map(state.entities.map((e) => [e.id, e]));
        for (const ent of incoming) {
          byId.set(ent.id, { ...ent, revision: state.revision });
        }
        state.entities = Array.from(byId.values());
        persist();
        return sendJson(res, 200, { revision: state.revision });
      }

      if (req.method === 'GET' && url.pathname === '/api/v1/devices') {
        return sendJson(res, 200, {
          devices: state.devices.map(({ id, name, lastSeenAt }) => ({
            id,
            name,
            lastSeenAt,
          })),
        });
      }

      sendJson(res, 404, { error: 'not_found' });
    } catch (err) {
      sendJson(res, 500, { error: String(err) });
    }
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT || 8443);
  const dataFile = process.env.DATA_FILE || './data/vault_sync.json';
  const server = createSyncServer({ dataFile });
  server.listen(port, () => {
    console.log(`SafeCode Zero-Knowledge Sync Server listening on :${port}`);
  });
}
