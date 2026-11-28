import { decryptJsonWithKey, deriveAesKey, encryptJsonWithKey, generateSecurePassword } from './crypto.js';
import { matchCredentialUrl } from './domain.js';
import { clearQuickRecord, readQuickRecord, writeQuickRecord } from './quick_storage.js';

const quickIntervals = [1, 3, 7, 10, 14, 30];
let unlockedItems = null;
let unlockedKey = null;
let salt = null;
let fullVerification = null;
let queue = Promise.resolve();

function lock() {
  unlockedItems = null;
  unlockedKey = null;
  salt = null;
  fullVerification = null;
}

async function readSettings() {
  const { quickUnlock } = await chrome.storage.local.get('quickUnlock');
  return {
    enabled: quickUnlock?.enabled === true,
    days: quickIntervals.includes(quickUnlock?.days) ? quickUnlock.days : 10,
  };
}

async function readQuickUnlock(settings) {
  if (!settings.enabled) return null;
  try {
    return await readQuickRecord();
  } catch (_) {
    return null;
  }
}

async function saveQuickUnlock(settings) {
  if (!settings.enabled || !fullVerification || !unlockedKey) {
    await clearQuickRecord();
    return;
  }
  const keyBytes = new Uint8Array(await crypto.subtle.exportKey('raw', unlockedKey));
  try {
    await writeQuickRecord({
      ...fullVerification, key: Array.from(keyBytes), attempts: 0,
    });
  } finally {
    keyBytes.fill(0);
  }
}

chrome.alarms.onAlarm.addListener(({ name }) => {
  queue = queue.then(async () => {
    if (name === 'safecode_idle_lock') lock();
  }).catch(() => {});
});

function touchLockTimer() {
  return chrome.alarms.create('safecode_idle_lock', { delayInMinutes: 5 });
}

function prefixMatches(expected, input) {
  const candidate = Array.from(input);
  let difference = expected.length ^ candidate.length;
  for (let i = 0; i < expected.length; i++) {
    difference |= expected[i].codePointAt(0) ^ (candidate[i]?.codePointAt(0) ?? 0);
  }
  return difference === 0;
}

async function handleMessage(msg) {
  switch (msg.type) {
    case 'GET_STATUS': {
      const { encryptedVault } = await chrome.storage.local.get('encryptedVault');
      const settings = await readSettings();
      return {
        initialized: Boolean(encryptedVault),
        unlocked: unlockedItems !== null,
        quickAvailable: Boolean(await readQuickUnlock(settings)),
        quickSettings: settings,
      };
    }
    case 'UNLOCK_OR_INIT': {
      if (typeof msg.password !== 'string' || !msg.password) return { ok: false };
      const { encryptedVault } = await chrome.storage.local.get('encryptedVault');
      const nextSalt = encryptedVault
        ? Uint8Array.from(atob(encryptedVault.salt), c => c.charCodeAt(0))
        : crypto.getRandomValues(new Uint8Array(16));
      const key = await deriveAesKey(msg.password, nextSalt, true);
      const items = encryptedVault ? await decryptJsonWithKey(encryptedVault, key) : [];
      if (!encryptedVault) {
        await chrome.storage.local.set({ encryptedVault: await encryptJsonWithKey(items, key, nextSalt) });
      }
      unlockedItems = items;
      unlockedKey = key;
      salt = nextSalt;
      const chars = Array.from(msg.password);
      fullVerification = chars.length >= 8
        ? { prefix: chars.slice(0, 4), remindedAt: Date.now() }
        : null;
      const settings = await readSettings();
      if (settings.enabled) await saveQuickUnlock(settings).catch(() => {});
      await touchLockTimer();
      return { ok: true, itemCount: items.length };
    }
    case 'SET_QUICK_UNLOCK': {
      if (!unlockedKey) return { ok: false };
      const before = await readSettings();
      const settings = {
        enabled: msg.enabled === true,
        days: quickIntervals.includes(msg.days) ? msg.days : before.days,
      };
      await saveQuickUnlock(settings);
      await chrome.storage.local.set({ quickUnlock: settings });
      return { ok: true, armed: Boolean(await readQuickUnlock(settings)) };
    }
    case 'QUICK_UNLOCK': {
      if (unlockedKey || typeof msg.prefix !== 'string') return { ok: false };
      const settings = await readSettings();
      const verification = await readQuickUnlock(settings);
      if (!verification) return { ok: false };
      if (!prefixMatches(verification.prefix, msg.prefix)) {
        verification.attempts++;
        if (verification.attempts >= 3) await clearQuickRecord();
        else await writeQuickRecord(verification);
        return { ok: false };
      }
      const { encryptedVault } = await chrome.storage.local.get('encryptedVault');
      const keyBytes = Uint8Array.from(verification.key);
      try {
        const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', true, ['encrypt', 'decrypt']);
        const items = await decryptJsonWithKey(encryptedVault, key);
        salt = Uint8Array.from(atob(encryptedVault.salt), c => c.charCodeAt(0));
        unlockedKey = key;
        unlockedItems = items;
        const now = Date.now();
        const reminder = now - verification.remindedAt >= settings.days * 86400000;
        fullVerification = {
          prefix: verification.prefix,
          remindedAt: reminder ? now : verification.remindedAt,
        };
        await saveQuickUnlock(settings);
        await touchLockTimer();
        return { ok: true, reminder };
      } catch (_) {
        lock();
        await clearQuickRecord();
        return { ok: false };
      } finally {
        keyBytes.fill(0);
      }
    }
    case 'LOCK':
      lock();
      return { ok: true };
    case 'MATCH_FOR_URL': {
      if (!unlockedItems) return { locked: true, matches: [] };
      await touchLockTimer();
      const matches = unlockedItems.filter((item) =>
        (item.urls || []).some((u) => matchCredentialUrl(msg.url, u).matched)
      );
      return { locked: false, matches };
    }
    case 'ADD_ITEM': {
      if (!unlockedItems || !unlockedKey) return { ok: false, error: '保险库已锁定' };
      const items = [{
        id: crypto.randomUUID(),
        title: msg.item.title || '未命名',
        username: msg.item.username || '',
        password: msg.item.password || '',
        urls: msg.item.url ? [msg.item.url] : [],
      }, ...unlockedItems];
      const box = await encryptJsonWithKey(items, unlockedKey, salt);
      await chrome.storage.local.set({ encryptedVault: box });
      unlockedItems = items;
      await touchLockTimer();
      return { ok: true };
    }
    case 'GEN_PASSWORD':
      return { password: generateSecurePassword(msg.length || 16) };
    default:
      return { ok: false };
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || sender.url !== chrome.runtime.getURL('popup.html')) return false;
  queue = queue
    .then(() => handleMessage(msg))
    .then(sendResponse, () => sendResponse({ ok: false }));
  return true;
});
