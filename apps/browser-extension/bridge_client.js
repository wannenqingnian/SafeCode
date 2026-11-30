/**
 * 浏览器扩展 <-> 桌面端本地加密桥接客户端（ECDH P-256 + HKDF-SHA256 + AES-256-GCM）
 */
const enc = new TextEncoder();
const dec = new TextDecoder();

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

  const keyPair = await crypto.subtle.generateKey(
    { name: 'X25519' },
    true,
    ['deriveBits']
  );
  const clientRawPub = new Uint8Array(await crypto.subtle.exportKey('raw', keyPair.publicKey));

  const resp = await fetchImpl(`${baseUrl}/v1/pair`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      clientId,
      clientName,
      pairingCode: cleanedCode,
      clientPublicKey: bytesToBase64(clientRawPub),
    }),
  });
  const data = await resp.json();
  if (!resp.ok || !data.ok || !data.serverPublicKey) {
    throw new Error(data.error || '配对失败，请确认配对码是否正确');
  }

  const serverRawPub = base64ToBytes(data.serverPublicKey);
  const serverPubKey = await crypto.subtle.importKey(
    'raw',
    serverRawPub,
    { name: 'X25519' },
    false,
    []
  );
  const sharedBits = await crypto.subtle.deriveBits(
    { name: 'X25519', public: serverPubKey },
    keyPair.privateKey,
    256
  );
  const hkdfBase = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
  const bridgeKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: enc.encode(cleanedCode),
      info: enc.encode('safecode-bridge-v1'),
    },
    hkdfBase,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
  const rawBridgeKey = new Uint8Array(await crypto.subtle.exportKey('raw', bridgeKey));
  return {
    baseUrl,
    clientId,
    clientName,
    bridgeKeyB64: bytesToBase64(rawBridgeKey),
    seq: 0,
  };
}

export async function callBridgeRpc(session, method, params = {}, fetchImpl = fetch) {
  if (!session?.bridgeKeyB64 || !session?.clientId) {
    throw new Error('未配对桌面客户端');
  }
  const key = await crypto.subtle.importKey(
    'raw',
    base64ToBytes(session.bridgeKeyB64),
    'AES-GCM',
    false,
    ['encrypt', 'decrypt']
  );
  const nextSeq = (session.seq || 0) + 1;
  session.seq = nextSeq;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const payload = enc.encode(JSON.stringify({ seq: nextSeq, method, params }));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, payload));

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
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: respIv }, key, respCt);
  return JSON.parse(dec.decode(pt));
}
