import init, { derive_extension_key, generate_password, open, seal } from './wasm/safecode_wasm.js';

const enc = new TextEncoder();
const dec = new TextDecoder();
let wasmReady;

export function prepareCrypto() {
  return wasmReady ??= init().catch((error) => {
    wasmReady = undefined;
    throw error;
  });
}

function encodeBase64(bytes) {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 8192) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
  }
  return btoa(binary);
}

export async function generateSecurePassword(length = 16) {
  const alphabet =
    'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+';
  if (!Number.isInteger(length) || length < 1 || length > 128) {
    throw new RangeError('Password length must be between 1 and 128');
  }
  await prepareCrypto();
  return generate_password(length, alphabet);
}

export async function deriveAesKey(masterPassword, saltBytes) {
  await prepareCrypto();
  const password = enc.encode(masterPassword);
  try {
    return derive_extension_key(password, saltBytes);
  } finally {
    password.fill(0);
  }
}

export async function encryptJson(obj, masterPassword) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveAesKey(masterPassword, salt);
  try {
    return await encryptJsonWithKey(obj, key, salt);
  } finally {
    key.fill(0);
  }
}

export async function encryptJsonWithKey(obj, key, salt) {
  await prepareCrypto();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = enc.encode(JSON.stringify(obj));
  try {
    const ct = seal(2, key, iv, new Uint8Array(), plaintext);
    return { v: 1, salt: encodeBase64(salt), iv: encodeBase64(iv), ct: encodeBase64(ct) };
  } finally {
    plaintext.fill(0);
  }
}

export async function decryptJson(box, masterPassword) {
  const salt = Uint8Array.from(atob(box.salt), (c) => c.charCodeAt(0));
  const key = await deriveAesKey(masterPassword, salt);
  try {
    return await decryptJsonWithKey(box, key);
  } finally {
    key.fill(0);
  }
}

export async function decryptJsonWithKey(box, key) {
  await prepareCrypto();
  const iv = Uint8Array.from(atob(box.iv), (c) => c.charCodeAt(0));
  const ct = Uint8Array.from(atob(box.ct), (c) => c.charCodeAt(0));
  const pt = open(2, key, iv, new Uint8Array(), ct);
  try {
    return JSON.parse(dec.decode(pt));
  } finally {
    pt.fill(0);
  }
}
