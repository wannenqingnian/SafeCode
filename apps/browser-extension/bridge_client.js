/**
 * 浏览器扩展 <-> 桌面端本地加密桥接客户端（X25519 + HKDF-SHA256 + AES-256-GCM）
 */
import { prepareCrypto } from './crypto.js';
import { derive_bridge_key, open, random_bytes, seal, x25519_public } from './wasm/safecode_wasm.js';

const enc = new TextEncoder();
const dec = new TextDecoder();
const noAad = new Uint8Array();
const aes256Gcm = 2;

export const DEFAULT_BRIDGE_URL = 'http://127.0.0.1:49173';

function bytesToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export async function checkBridgeHealth(baseUrl = DEFAULT_BRIDGE_URL, fetchImpl = fetch) {
  try {
    const resp = await fetchImpl(`${baseUrl}/v1/health`, { method: 'GET' });
    if (!resp.ok) return { ok: false };
    return await resp.json();
  } catch {
    return { ok: false };
  }
}

export async function pairWithDesktop({
  baseUrl = DEFAULT_BRIDGE_URL,
  pairingCode,
  clientName = 'SafeCode Browser Extension',
  clientId = crypto.randomUUID(),
  fetchImpl = fetch,
}) {
  const cleanedCode = String(pairingCode || '').replace(/[^0-9]/g, '');
  if (cleanedCode.length !== 6) {
    throw new Error('请输入 6 位数字配对码');
  }

  await prepareCrypto();
  const seed = random_bytes(32);
  try {
    const resp = await fetchImpl(`${baseUrl}/v1/pair`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        clientId,
        clientName,
        pairingCode: cleanedCode,
        clientPublicKey: bytesToBase64(x25519_public(seed)),
      }),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok || !data.serverPublicKey) {
      throw new Error(data.error || '配对失败，请确认配对码是否正确');
    }
    const code = enc.encode(cleanedCode);
    try {
      const key = derive_bridge_key(seed, base64ToBytes(data.serverPublicKey), code);
      try {
        return { baseUrl, clientId, clientName, bridgeKeyB64: bytesToBase64(key), seq: 0 };
      } finally {
        key.fill(0);
      }
    } finally {
      code.fill(0);
    }
  } finally {
    seed.fill(0);
  }
}

export async function callBridgeRpc(session, method, params = {}, fetchImpl = fetch) {
  if (!session?.bridgeKeyB64 || !session?.clientId) {
    throw new Error('未配对桌面客户端');
  }
  await prepareCrypto();
  const key = base64ToBytes(session.bridgeKeyB64);
  try {
    return await sendEncryptedRpc(session, method, params, fetchImpl, key);
  } finally {
    key.fill(0);
  }
}

async function sendEncryptedRpc(session, method, params, fetchImpl, key) {
  const nextSeq = (session.seq || 0) + 1;
  session.seq = nextSeq;
  const iv = random_bytes(12);
  const payload = enc.encode(JSON.stringify({ seq: nextSeq, method, params }));
  let ct;
  try {
    ct = seal(aes256Gcm, key, iv, noAad, payload);
  } finally {
    payload.fill(0);
  }

  const resp = await fetchImpl(`${session.baseUrl || DEFAULT_BRIDGE_URL}/v1/rpc`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      clientId: session.clientId,
      iv: bytesToBase64(iv),
      ct: bytesToBase64(ct),
    }),
  });
  const data = await resp.json();
  if (!resp.ok || !data.ok) {
    throw new Error(data.error || `bridge_http_${resp.status}`);
  }
  const respIv = base64ToBytes(data.iv);
  const respCt = base64ToBytes(data.ct);
  const pt = open(aes256Gcm, key, respIv, noAad, respCt);
  try {
    return JSON.parse(dec.decode(pt));
  } finally {
    pt.fill(0);
  }
}
