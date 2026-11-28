import { decryptJson, encryptJson, generateSecurePassword } from './crypto.js';
import { matchCredentialUrl } from './domain.js';

// 仅在 Service Worker 内存中保存已解锁条目与主密码，绝不明文落盘
let unlockedItems = null;
let sessionPassword = null;

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'safecode_idle_lock') {
    unlockedItems = null;
    sessionPassword = null;
  }
});

function touchLockTimer() {
  chrome.alarms.create('safecode_idle_lock', { delayInMinutes: 5 });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    switch (msg.type) {
      case 'GET_STATUS': {
        const stored = await chrome.storage.local.get(['encryptedVault']);
        sendResponse({
          initialized: Boolean(stored.encryptedVault),
          unlocked: unlockedItems !== null,
          itemCount: unlockedItems ? unlockedItems.length : 0,
        });
        break;
      }
      case 'UNLOCK_OR_INIT': {
        const stored = await chrome.storage.local.get(['encryptedVault']);
        if (!stored.encryptedVault) {
          unlockedItems = [];
          sessionPassword = msg.password;
          const box = await encryptJson(unlockedItems, sessionPassword);
          await chrome.storage.local.set({ encryptedVault: box });
        } else {
          unlockedItems = await decryptJson(stored.encryptedVault, msg.password);
          sessionPassword = msg.password;
        }
        touchLockTimer();
        sendResponse({ ok: true, itemCount: unlockedItems.length });
        break;
      }
      case 'LOCK': {
        unlockedItems = null;
        sessionPassword = null;
        sendResponse({ ok: true });
        break;
      }
      case 'MATCH_FOR_URL': {
        if (!unlockedItems) {
          sendResponse({ locked: true, matches: [] });
          break;
        }
        touchLockTimer();
        const matches = unlockedItems.filter((item) =>
          (item.urls || []).some((u) => matchCredentialUrl(msg.url, u).matched)
        );
        sendResponse({ locked: false, matches });
        break;
      }
      case 'ADD_ITEM': {
        if (!unlockedItems || !sessionPassword) {
          sendResponse({ ok: false, error: '保险库已锁定' });
          break;
        }
        touchLockTimer();
        unlockedItems.unshift({
          id: crypto.randomUUID(),
          title: msg.item.title || '未命名',
          username: msg.item.username || '',
          password: msg.item.password || '',
          urls: msg.item.url ? [msg.item.url] : [],
        });
        const box = await encryptJson(unlockedItems, sessionPassword);
        await chrome.storage.local.set({ encryptedVault: box });
        sendResponse({ ok: true });
        break;
      }
      case 'GEN_PASSWORD': {
        sendResponse({ password: generateSecurePassword(msg.length || 16) });
        break;
      }
      default:
        sendResponse({ ok: false });
    }
  })().catch((err) => sendResponse({ ok: false, error: String(err) }));
  return true;
});
