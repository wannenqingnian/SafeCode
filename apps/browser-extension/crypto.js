/**
 * 浏览器扩展零知识加密工具（Web Crypto API：PBKDF2-SHA256 + AES-256-GCM + CSPRNG 密码生成）
 */
const enc = new TextEncoder();
const dec = new TextDecoder();

export function generateSecurePassword(length = 16) {
  const alphabet =
    'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+';
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

export async function deriveAesKey(masterPassword, saltBytes, extractable = false) {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(masterPassword),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: 200000,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    extractable,
    ['encrypt', 'decrypt']
  );
}

export async function encryptJson(obj, masterPassword) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveAesKey(masterPassword, salt);
  return encryptJsonWithKey(obj, key, salt);
}

export async function encryptJsonWithKey(obj, key, salt) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    enc.encode(JSON.stringify(obj))
  );
  return {
    v: 1,
    salt: btoa(String.fromCharCode(...salt)),
    iv: btoa(String.fromCharCode(...iv)),
    ct: btoa(String.fromCharCode(...new Uint8Array(ct))),
  };
}

export async function decryptJson(box, masterPassword) {
  const salt = Uint8Array.from(atob(box.salt), (c) => c.charCodeAt(0));
  const key = await deriveAesKey(masterPassword, salt);
  return decryptJsonWithKey(box, key);
}

export async function decryptJsonWithKey(box, key) {
  const iv = Uint8Array.from(atob(box.iv), (c) => c.charCodeAt(0));
  const ct = Uint8Array.from(atob(box.ct), (c) => c.charCodeAt(0));
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return JSON.parse(dec.decode(pt));
}
