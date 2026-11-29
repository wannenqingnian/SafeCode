import assert from 'node:assert/strict';
import test from 'node:test';
import { decryptJson, encryptJson, generateSecurePassword } from '../crypto.js';
import { matchCredentialUrl } from '../domain.js';
import { sealQuickUnlock, openQuickUnlock } from '../quick_storage.js';

test('Anti-phishing URL matcher requires the exact HTTPS origin', () => {
  assert.equal(
    matchCredentialUrl('https://github.com/login', 'https://github.com').matched,
    true
  );
  assert.equal(
    matchCredentialUrl('http://github.com/login', 'https://github.com').matched,
    false
  );
  assert.equal(
    matchCredentialUrl('https://evil-github.com/login', 'https://github.com').matched,
    false
  );
  assert.equal(
    matchCredentialUrl('https://accounts.google.com', 'https://mail.google.com').matched,
    false
  );
  assert.equal(matchCredentialUrl('https://github.com:8443', 'github.com').matched, false);
  assert.equal(matchCredentialUrl('https://github.com', 'https://user@github.com').matched, false);
  assert.equal(matchCredentialUrl('https://github.com:443', 'github.com').matched, true);
});

test('Web Crypto AES-256-GCM encrypt/decrypt round-trip and wrong-password rejection', async () => {
  const pwd = generateSecurePassword(20);
  assert.equal(pwd.length, 20);
  const box = await encryptJson([{ title: 'Bank', password: 'Secret#123' }], 'Master#2026');
  assert.equal(JSON.stringify(box).includes('Secret#123'), false);
  const plain = await decryptJson(box, 'Master#2026');
  assert.equal(plain[0].password, 'Secret#123');
  await assert.rejects(() => decryptJson(box, 'WrongPassword'));
});

test('Quick unlock data stays encrypted through a browser key round trip', async () => {
  const key = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
  const record = { prefix: ['a', 'b', 'c', 'd'], attempts: 1 };
  const sealed = await sealQuickUnlock(key, record);
  assert.deepEqual(await openQuickUnlock(structuredClone(key), structuredClone(sealed)), record);
  await assert.rejects(crypto.subtle.exportKey('raw', key));
});
