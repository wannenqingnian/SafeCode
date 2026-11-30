/**
 * SafeCode WebAuthn / FIDO2 可同步通行密钥核心协议模块（ES256 / P-256）。
 * 与 Android 端 PasskeyProtocol.kt / PasskeyStore.kt 保持字节级兼容：
 * - credentialId: 32 字节随机数（Base64URL 无 padding）
 * - privateKeyPkcs8: 标准 PKCS#8 DER EC P-256 私钥（Base64URL 无 padding）
 * - flags: UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10) = 0x1D（注册时含 AT 0x40 = 0x5D）
 * - signCount: 0（可同步多设备通行密钥）
 * - signature: ASN.1 DER 编码 ECDSA 签名
 */

const enc = new TextEncoder();

export function bytesToBase64Url(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error('invalid_base64url');
  }
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const RP_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function isValidRpIdForOrigin(rpId, originUrl) {
  if (typeof rpId !== 'string' || typeof originUrl !== 'string') return false;
  let parsed;
  try {
    parsed = new URL(originUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:' || !parsed.hostname) return false;
  const host = parsed.hostname.toLowerCase();
  const rp = rpId.trim().toLowerCase();
  if (!rp || rp.length > 253 || !rp.includes('.')) return false;
  if (rp.split('.').some((label) => !RP_LABEL_RE.test(label))) return false;
  return host === rp || host.endsWith(`.${rp}`);
}

export async function sha256(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return new Uint8Array(digest);
}

export async function buildClientDataJson(type, challengeB64Url, origin) {
  const jsonText = JSON.stringify({
    type,
    challenge: challengeB64Url,
    origin,
    crossOrigin: false,
  });
  const jsonBytes = enc.encode(jsonText);
  const hash = await sha256(jsonBytes);
  return { jsonBytes, hash };
}

function concatBytes(...chunks) {
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function cborHead(major, value) {
  const prefix = major << 5;
  if (value < 24) return new Uint8Array([prefix | value]);
  if (value < 256) return new Uint8Array([prefix | 24, value]);
  if (value < 65536) return new Uint8Array([prefix | 25, (value >> 8) & 0xff, value & 0xff]);
  return new Uint8Array([
    prefix | 26,
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ]);
}

function cborInt(n) {
  return n >= 0 ? cborHead(0, n) : cborHead(1, -1 - n);
}

function cborBytes(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return concatBytes(cborHead(2, arr.length), arr);
}

function cborText(str) {
  const arr = enc.encode(str);
  return concatBytes(cborHead(3, arr.length), arr);
}

/**
 * COSE EC2 ES256 公钥：{1: 2, 3: -7, -1: 1, -2: x(32B), -3: y(32B)}
 */
export function encodeCborCoseEc2PublicKey(xBytes, yBytes) {
  if (xBytes.length !== 32 || yBytes.length !== 32) {
    throw new Error('invalid_p256_coords');
  }
  return concatBytes(
    cborHead(5, 5),
    cborInt(1), cborInt(2),
    cborInt(3), cborInt(-7),
    cborInt(-1), cborInt(1),
    cborInt(-2), cborBytes(xBytes),
    cborInt(-3), cborBytes(yBytes)
  );
}

export async function buildAuthenticatorData({
  rpId,
  credentialIdBytes = null,
  publicKeyX = null,
  publicKeyY = null,
  syncable = true,
}) {
  const rpIdHash = await sha256(enc.encode(rpId.toLowerCase()));
  const baseFlags = syncable ? 0x1d : 0x05;
  const hasAttested = Boolean(credentialIdBytes && publicKeyX && publicKeyY);
  const flags = new Uint8Array([hasAttested ? baseFlags | 0x40 : baseFlags]);
  const signCount = new Uint8Array(4); // 0

  if (!hasAttested) {
    return concatBytes(rpIdHash, flags, signCount);
  }
  if (credentialIdBytes.length !== 32) {
    throw new Error('invalid_credential_id_length');
  }
  const aaguid = new Uint8Array(16);
  const credLen = new Uint8Array([0, credentialIdBytes.length]);
  const coseKey = encodeCborCoseEc2PublicKey(publicKeyX, publicKeyY);
  return concatBytes(rpIdHash, flags, signCount, aaguid, credLen, credentialIdBytes, coseKey);
}

export function buildAttestationObject(authDataBytes) {
  return concatBytes(
    cborHead(5, 3),
    cborText('fmt'), cborText('none'),
    cborText('attStmt'), cborHead(5, 0),
    cborText('authData'), cborBytes(authDataBytes)
  );
}

function derInteger(raw) {
  let start = 0;
  while (start < raw.length - 1 && raw[start] === 0) start++;
  const trimmed = raw.subarray(start);
  const needPad = (trimmed[0] & 0x80) !== 0;
  const out = new Uint8Array(2 + (needPad ? 1 : 0) + trimmed.length);
  out[0] = 0x02;
  out[1] = trimmed.length + (needPad ? 1 : 0);
  if (needPad) {
    out[2] = 0x00;
    out.set(trimmed, 3);
  } else {
    out.set(trimmed, 2);
  }
  return out;
}

/**
 * 将 Web Crypto ECDSA 输出的 64 字节 IEEE P1363 (r || s) 转换为 ASN.1 DER 签名
 */
export function p1363ToDerSignature(p1363Bytes) {
  const arr = p1363Bytes instanceof Uint8Array ? p1363Bytes : new Uint8Array(p1363Bytes);
  if (arr.length !== 64) throw new Error('invalid_p1363_signature');
  const r = derInteger(arr.subarray(0, 32));
  const s = derInteger(arr.subarray(32, 64));
  const totalLen = r.length + s.length;
  return concatBytes(new Uint8Array([0x30, totalLen]), r, s);
}

export async function createSyncablePasskey({
  rpId,
  origin,
  challengeB64Url,
  userHandleB64Url,
  username,
}) {
  const rp = rpId.trim().toLowerCase();
  const credentialIdBytes = crypto.getRandomValues(new Uint8Array(32));
  const credentialId = bytesToBase64Url(credentialIdBytes);

  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );

  const pkcs8Bytes = new Uint8Array(await crypto.subtle.exportKey('pkcs8', keyPair.privateKey));
  const spkiBytes = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey));
  const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', keyPair.publicKey));
  if (rawPub.length !== 65 || rawPub[0] !== 0x04) {
    throw new Error('unexpected_p256_raw_key');
  }
  const x = rawPub.subarray(1, 33);
  const y = rawPub.subarray(33, 65);

  const { jsonBytes: clientDataJSON } = await buildClientDataJson(
    'webauthn.create',
    challengeB64Url,
    origin
  );
  const authenticatorData = await buildAuthenticatorData({
    rpId: rp,
    credentialIdBytes,
    publicKeyX: x,
    publicKeyY: y,
    syncable: true,
  });
  const attestationObject = buildAttestationObject(authenticatorData);

  return {
    credentialId,
    rpId: rp,
    userHandle: userHandleB64Url,
    username,
    privateKeyPkcs8: bytesToBase64Url(pkcs8Bytes),
    clientDataJSON: bytesToBase64Url(clientDataJSON),
    authenticatorData: bytesToBase64Url(authenticatorData),
    attestationObject: bytesToBase64Url(attestationObject),
    publicKeySpki: bytesToBase64Url(spkiBytes),
    publicKeyAlgorithm: -7,
  };
}

export async function signPasskeyAssertion({
  rpId,
  origin,
  challengeB64Url,
  credentialId,
  userHandle,
  privateKeyPkcs8,
}) {
  const rp = rpId.trim().toLowerCase();
  const { jsonBytes: clientDataJSON, hash: clientDataHash } = await buildClientDataJson(
    'webauthn.get',
    challengeB64Url,
    origin
  );
  const authenticatorData = await buildAuthenticatorData({
    rpId: rp,
    syncable: true,
  });

  const pkcs8Bytes = base64UrlToBytes(privateKeyPkcs8);
  const privateKey = await crypto.subtle.importKey(
    'pkcs8',
    pkcs8Bytes,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  pkcs8Bytes.fill(0);

  const signedPayload = concatBytes(authenticatorData, clientDataHash);
  const p1363Sig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, signedPayload)
  );
  const derSig = p1363ToDerSignature(p1363Sig);

  return {
    credentialId,
    clientDataJSON: bytesToBase64Url(clientDataJSON),
    authenticatorData: bytesToBase64Url(authenticatorData),
    signature: bytesToBase64Url(derSig),
    userHandle,
  };
}
