import assert from 'node:assert/strict';
import test from 'node:test';
import { decryptJson, encryptJson, generateSecurePassword } from '../crypto.js';
import { matchCredentialUrl } from '../domain.js';

test('Anti-phishing URL matcher blocks HTTP downgrade and matches exact/eTLD+1 domains', () => {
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
    true
  );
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
