const encoder = new TextEncoder();
const decoder = new TextDecoder();

let database;
function openDatabase() {
  database ??= new Promise((resolve, reject) => {
    const request = indexedDB.open('safecode-quick-unlock', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('secrets');
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  return database;
}

async function read(name) {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const request = db.transaction('secrets').objectStore('secrets').get(name);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function write(operation) {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction('secrets', 'readwrite');
    operation(transaction.objectStore('secrets'));
    transaction.oncomplete = () => resolve();
    transaction.onabort = () => reject(transaction.error);
  });
}

export async function sealQuickUnlock(key, record) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = encoder.encode(JSON.stringify(record));
  try {
    return { iv, box: await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoded) };
  } finally {
    encoded.fill(0);
  }
}

export async function openQuickUnlock(key, sealed) {
  const encoded = new Uint8Array(
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv: sealed.iv }, key, sealed.box)
  );
  try {
    return JSON.parse(decoder.decode(encoded));
  } finally {
    encoded.fill(0);
  }
}

export async function readQuickRecord() {
  const sealed = await read('record');
  if (!sealed) return null;
  const key = await read('key');
  if (!key) return null;
  return openQuickUnlock(key, sealed);
}

export async function writeQuickRecord(record) {
  let key = await read('key');
  if (!key) {
    key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  const sealed = await sealQuickUnlock(key, record);
  await write(store => {
    store.put(key, 'key');
    store.put(sealed, 'record');
  });
}

export function clearQuickRecord() {
  return write(store => store.clear());
}
