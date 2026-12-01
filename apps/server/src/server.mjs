import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

function writeSnapshot(file, contents) {
  const temporary = `${file}.${crypto.randomUUID()}.tmp`;
  try {
    const fd = fs.openSync(temporary, 'wx', 0o600);
    try {
      fs.writeFileSync(fd, contents);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(temporary, file);
    if (process.platform !== 'win32') {
      const dir = fs.openSync(path.dirname(file), 'r');
      try {
        fs.fsyncSync(dir);
      } finally {
        fs.closeSync(dir);
      }
    }
  } finally {
    fs.rmSync(temporary, { force: true });
  }
}

/**
 * SafeCode 自托管零知识同步服务端：
 * - 服务端不接触明文密码，仅验证客户端提交的 AuthKey 哈希并存储端到端密文
 * - 支持增量拉取 (/api/v1/sync/pull?since_revision=N) 与乐观锁推送 (/api/v1/sync/push)
 * - 并发冲突返回 HTTP 409 Conflict + 最新密文供客户端本地解密三方合并
 */
const tokenTtlMs = 30 * 24 * 60 * 60 * 1000;

export function createSyncServer({ dataFile = null, enrollmentKey = '', now = Date.now } = {}) {
  const digest = (value) => crypto.createHash('sha256').update(value).digest('hex');
  const enrollmentHash = enrollmentKey ? digest(enrollmentKey) : null;
  let state = {
    revision: 0,
    entities: [],
    devices: [],
    enrollmentHash,
  };
  let lastPersisted = null;
  let storageUnavailable = false;

  if (dataFile) {
    try {
      lastPersisted = fs.readFileSync(dataFile);
      state = JSON.parse(lastPersisted.toString('utf8'));
      if (!Number.isSafeInteger(state?.revision) || state.revision < 0 ||
          !Array.isArray(state.entities) || !Array.isArray(state.devices) ||
          state.entities.some((entry) => typeof entry?.id !== 'string' || !entry.id) ||
          state.devices.some((device) => !device || typeof device !== 'object')) {
        throw new Error('Invalid vault storage format');
      }
    } catch (error) {
      if (error.code !== 'ENOENT' || fs.existsSync(`${dataFile}.bak`)) {
        throw new Error('Cannot open vault storage. Check the primary file and its .bak backup.', { cause: error });
      }
    }
  }
  // The old registration endpoint could issue tokens without proving identity.
  // Preserve ciphertext and revision, but invalidate tokens from that version.
  if (state.enrollmentHash !== enrollmentHash || !enrollmentHash) {
    state.devices = [];
  }
  state.enrollmentHash = enrollmentHash;
  delete state.authHash;

  function activeDevice(device) {
    return Number.isSafeInteger(device.expiresAt) && device.expiresAt > now();
  }

  // Legacy tokens lack an expiry and must be enrolled again.
  state.devices = state.devices.filter(activeDevice);

  function enrollmentAuthorized(value) {
    return enrollmentHash !== null && typeof value === 'string' && crypto.timingSafeEqual(
      Buffer.from(digest(value), 'hex'), Buffer.from(enrollmentHash, 'hex'),
    );
  }

  function deviceAuthorized(req) {
    const token = /^Bearer ([A-Za-z0-9_-]{32})$/i.exec(req.headers.authorization ?? '')?.[1];
    if (!token) return false;
    const tokenHash = digest(token);
    return state.devices.some((device) => activeDevice(device) && device.tokenHash === tokenHash);
  }

  function commit(nextState) {
    if (storageUnavailable) throw new Error('storage_unavailable');
    if (dataFile) {
      try {
        fs.mkdirSync(path.dirname(dataFile), { recursive: true });
        const contents = Buffer.from(JSON.stringify(nextState, null, 2));
        if (lastPersisted !== null) writeSnapshot(`${dataFile}.bak`, lastPersisted);
        writeSnapshot(dataFile, contents);
        lastPersisted = contents;
      } catch (error) {
        storageUnavailable = true;
        throw error;
      }
    }
    state = nextState;
  }

  function sendJson(res, status, obj) {
    const body = JSON.stringify(obj);
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(body),
    });
    res.end(body);
  }

  async function readJson(req, maxBytes) {
    if (Number(req.headers['content-length']) > maxBytes) {
      throw Object.assign(new Error(), { status: 413 });
    }
    const chunks = [];
    let size = 0;
    for await (const chunk of req.iterator({ destroyOnReturn: false })) {
      size += chunk.length;
      if (size > maxBytes) throw Object.assign(new Error(), { status: 413 });
      chunks.push(chunk);
    }
    const raw = Buffer.concat(chunks).toString('utf8');
    return raw ? JSON.parse(raw) : {};
  }

  return http.createServer({ requestTimeout: 60000, headersTimeout: 10000 }, async (req, res) => {
    try {
      if (storageUnavailable) return sendJson(res, 503, { error: 'storage_unavailable' });
      const url = new URL(req.url || '/', 'http://127.0.0.1');

      if (req.method === 'GET' && url.pathname === '/health') {
        return sendJson(res, 200, { status: 'ok', revision: state.revision });
      }

      if (req.method === 'POST' && url.pathname === '/api/v1/auth/register') {
        if (!enrollmentHash) return sendJson(res, 503, { error: 'enrollment_not_configured' });
        const body = await readJson(req, 8 * 1024);
        if (!enrollmentAuthorized(body?.authKey)) {
          return sendJson(res, 401, { error: 'unauthorized' });
        }
        const createdAt = now();
        const token = crypto.randomBytes(24).toString('base64url');
        const device = {
          id: crypto.randomUUID(),
          name: body.deviceName || 'SafeCode Device',
          tokenHash: digest(token),
          lastSeenAt: new Date(createdAt).toISOString(),
          expiresAt: createdAt + tokenTtlMs,
        };
        commit({ ...state, devices: [...state.devices.filter(activeDevice), device] });
        return sendJson(res, 201, {
          token,
          deviceId: device.id,
          expiresAt: new Date(device.expiresAt).toISOString(),
          revision: state.revision,
        });
      }

      const devicesPath = '/api/v1/devices';
      const isAdmin = () => enrollmentAuthorized(req.headers['x-safecode-enrollment-key']);
      if (req.method === 'DELETE' && url.pathname.startsWith(devicesPath + '/')) {
        if (!isAdmin()) return sendJson(res, 401, { error: 'unauthorized' });
        const id = url.pathname.slice(devicesPath.length + 1);
        const devices = state.devices.filter((device) => device.id !== id);
        if (devices.length === state.devices.length) {
          return sendJson(res, 404, { error: 'device_not_found' });
        }
        commit({ ...state, devices });
        return sendJson(res, 200, { revoked: true });
      }

      if ((url.pathname.startsWith('/api/v1/sync/') ||
           (url.pathname === devicesPath && !isAdmin())) && !deviceAuthorized(req)) {
        return sendJson(res, 401, { error: 'unauthorized' });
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
        const body = await readJson(req, 16 * 1024 * 1024);
        // The token may have expired or been revoked while the body streamed in.
        if (!deviceAuthorized(req)) return sendJson(res, 401, { error: 'unauthorized' });
        const baseRev = Number(body.base_revision ?? 0);
        if (baseRev !== state.revision) {
          return sendJson(res, 409, {
            error: 'revision_conflict',
            revision: state.revision,
            entities: state.entities,
          });
        }
        const incoming = body.entities;
        if (!Array.isArray(incoming) || incoming.some((entry) => typeof entry?.id !== 'string' || !entry.id)) {
          return sendJson(res, 400, { error: 'invalid_entities' });
        }
        const revision = state.revision + 1;
        const byId = new Map(state.entities.map((e) => [e.id, e]));
        for (const ent of incoming) {
          byId.set(ent.id, { ...ent, revision });
        }
        commit({ ...state, revision, entities: Array.from(byId.values()) });
        return sendJson(res, 200, { revision: state.revision });
      }

      if (req.method === 'GET' && url.pathname === devicesPath) {
        return sendJson(res, 200, {
          devices: state.devices.filter(activeDevice).map(({ id, name, lastSeenAt, expiresAt }) => ({
            id,
            name,
            lastSeenAt,
            expiresAt: new Date(expiresAt).toISOString(),
          })),
        });
      }

      sendJson(res, 404, { error: 'not_found' });
    } catch (err) {
      if (storageUnavailable) return sendJson(res, 503, { error: 'storage_unavailable' });
      if (err.status === 413) {
        res.setHeader('Connection', 'close');
        return sendJson(res, 413, { error: 'request_too_large' });
      }
      if (err instanceof SyntaxError) return sendJson(res, 400, { error: 'invalid_json' });
      sendJson(res, 500, { error: 'internal_error' });
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT || 8443);
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.DATA_FILE || './data/vault_sync.json';
  const server = createSyncServer({ dataFile, enrollmentKey: process.env.SAFECODE_ENROLLMENT_KEY });
  server.listen(port, host, () => {
    console.log(`SafeCode Zero-Knowledge Sync Server listening on ${host}:${port}`);
  });
}
