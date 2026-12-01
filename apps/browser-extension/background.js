import { decideCredentialAction } from './autofill_core.js';
import {
  DEFAULT_BRIDGE_URL,
  callBridgeRpc,
  checkBridgeHealth,
  pairWithDesktop,
} from './bridge_client.js';
import { decryptJsonWithKey, deriveAesKey, encryptJsonWithKey, generateSecurePassword } from './crypto.js';
import { httpsOrigin, matchCredentialUrl } from './domain.js';
import { clearQuickRecord, removeLegacyQuickStorage, readQuickRecord, writeQuickRecord } from './quick_storage.js';
import { isValidRpIdForOrigin } from './webauthn_core.js';

const quickIntervals = [1, 3, 7, 10, 14, 30];
let unlockedItems = null;
let unlockedKey = null;
let salt = null;
let fullVerification = null;
let fillGeneration = crypto.randomUUID();
// Existing installs must delete both the old record and its persistent key.
chrome.runtime.onInstalled.addListener(() => {
  removeLegacyQuickStorage().catch(() => {});
});
const localStorageReady = Promise.all([
  chrome.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }),
  chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }),
]);
let queue = localStorageReady.catch(() => {});

function lock() {
  fillGeneration = crypto.randomUUID();
  unlockedItems = null;
  unlockedKey = null;
  salt = null;
  fullVerification = null;
}

async function readBridgeSession() {
  const { desktopBridgeSession } = await chrome.storage.local.get('desktopBridgeSession');
  return desktopBridgeSession || null;
}

async function saveBridgeSession(session) {
  if (!session) {
    await chrome.storage.local.remove('desktopBridgeSession');
  } else {
    await chrome.storage.local.set({ desktopBridgeSession: session });
  }
}

async function queryBridgeOrNull(method, params = {}) {
  const session = await readBridgeSession();
  if (!session) return null;
  try {
    const res = await callBridgeRpc(session, method, params);
    await saveBridgeSession(session);
    return res;
  } catch (err) {
    if (String(err?.message || '').includes('unpaired_client')) {
      await saveBridgeSession(null);
    }
    return null;
  }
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

function splitLocalItems(url) {
  const logins = [];
  const cards = [];
  const identities = [];
  for (const item of unlockedItems || []) {
    const kind = item.kind || 'login';
    if (kind === 'card') {
      cards.push(item);
    } else if (kind === 'identity') {
      identities.push(item);
    } else if ((item.urls || []).some((u) => matchCredentialUrl(url, u).matched)) {
      logins.push(item);
    }
  }
  return { logins, cards, identities };
}

async function matchForUrl(url) {
  const origin = httpsOrigin(url);
  if (!origin) {
    return { locked: false, source: 'none', matches: [], logins: [], cards: [], identities: [] };
  }

  // 优先查询已配对的桌面端保险库
  const bridgeRes = await queryBridgeOrNull('match', { url });
  if (bridgeRes && bridgeRes.ok) {
    const logins = bridgeRes.logins || [];
    return {
      locked: bridgeRes.locked === true,
      source: 'desktop',
      matches: logins,
      logins,
      cards: bridgeRes.cards || [],
      identities: bridgeRes.identities || [],
    };
  }

  // 回退到本地扩展保险库
  if (!unlockedItems) {
    return { locked: true, source: 'local', matches: [], logins: [], cards: [], identities: [] };
  }
  const { logins, cards, identities } = splitLocalItems(url);
  return {
    locked: false,
    source: 'local',
    matches: logins,
    logins,
    cards,
    identities,
  };
}

async function suggestForUrl(url) {
  const result = await matchForUrl(url);
  const display = (item) => ({ id: item.id, title: item.title });
  return {
    locked: result.locked,
    source: result.source,
    generation: fillGeneration,
    logins: result.logins.map((item) => ({ ...display(item), username: item.username })),
    cards: result.cards.map((item) => ({
      ...display(item), tail: String(item.cardNumber || '').slice(-4),
    })),
    identities: result.identities.map(display),
  };
}

async function resolveFill(url, msg) {
  const group = { login: 'logins', card: 'cards', identity: 'identities' }[msg.kind];
  if (!['logins', 'cards', 'identities'].includes(group) ||
      msg.generation !== fillGeneration ||
      !['local', 'desktop'].includes(msg.source) ||
      typeof msg.id !== 'string') return { ok: false };
  const current = await matchForUrl(url);
  if (current.locked || current.source !== msg.source ||
      msg.generation !== fillGeneration) return { ok: false };
  const item = current[group].find((entry) => entry.id === msg.id);
  if (!item) return { ok: false };
  if (current.source === 'local') await touchLockTimer();
  if (msg.kind === 'login') {
    return { ok: true, item: { username: item.username, password: item.password } };
  }
  return { ok: true, item };
}

async function saveLocalItem(item) {
  if (!unlockedItems || !unlockedKey) return { ok: false, error: '保险库已锁定' };
  const record = {
    id: crypto.randomUUID(),
    kind: item.kind || 'login',
    title: item.title || '未命名',
    username: item.username || '',
    password: item.password || '',
    urls: item.url ? [item.url] : (item.urls || []),
    cardholder: item.cardholder || '',
    cardNumber: item.cardNumber || '',
    expiry: item.expiry || '',
    cvv: item.cvv || '',
    bankName: item.bankName || '',
    fullName: item.fullName || '',
    email: item.email || '',
    phone: item.phone || '',
    address: item.address || '',
    idNumber: item.idNumber || '',
  };
  const items = [record, ...unlockedItems];
  const box = await encryptJsonWithKey(items, unlockedKey, salt);
  await chrome.storage.local.set({ encryptedVault: box });
  unlockedItems = items;
  await touchLockTimer();
  return { ok: true, id: record.id, source: 'local' };
}

async function updateLocalCredential(id, password, username) {
  if (!unlockedItems || !unlockedKey) return { ok: false, error: '保险库已锁定' };
  const idx = unlockedItems.findIndex((i) => i.id === id);
  if (idx < 0) return { ok: false, error: '未找到对应条目' };
  const updated = {
    ...unlockedItems[idx],
    password,
    username: username || unlockedItems[idx].username,
  };
  const items = [...unlockedItems];
  items[idx] = updated;
  const box = await encryptJsonWithKey(items, unlockedKey, salt);
  await chrome.storage.local.set({ encryptedVault: box });
  unlockedItems = items;
  await touchLockTimer();
  return { ok: true, id, source: 'local' };
}

async function handlePopupMessage(msg) {
  await localStorageReady;
  switch (msg.type) {
    case 'GET_STATUS': {
      const { encryptedVault } = await chrome.storage.local.get('encryptedVault');
      const settings = await readSettings();
      const bridgeSession = await readBridgeSession();
      let desktopBridge = { paired: Boolean(bridgeSession), connected: false, unlocked: false };
      if (bridgeSession) {
        const statusRes = await queryBridgeOrNull('status');
        if (statusRes?.ok) {
          desktopBridge = {
            paired: true,
            connected: true,
            unlocked: statusRes.unlocked === true,
            itemCount: statusRes.itemCount || 0,
          };
        }
      } else {
        const health = await checkBridgeHealth(DEFAULT_BRIDGE_URL);
        desktopBridge.desktopReachable = health.ok === true;
      }
      return {
        initialized: Boolean(encryptedVault),
        unlocked: desktopBridge.connected ? desktopBridge.unlocked : unlockedItems !== null,
        localUnlocked: unlockedItems !== null,
        quickAvailable: Boolean(await readQuickUnlock(settings)),
        quickSettings: settings,
        desktopBridge,
      };
    }
    case 'PAIR_DESKTOP': {
      try {
        const session = await pairWithDesktop({
          baseUrl: msg.baseUrl || DEFAULT_BRIDGE_URL,
          pairingCode: msg.pairingCode,
          clientName: msg.clientName || 'SafeCode 浏览器扩展',
        });
        fillGeneration = crypto.randomUUID();
        await saveBridgeSession(session);
        const statusRes = await queryBridgeOrNull('status');
        return { ok: true, unlocked: statusRes?.unlocked === true };
      } catch (e) {
        return { ok: false, error: e.message || '配对失败' };
      }
    }
    case 'UNPAIR_DESKTOP': {
      fillGeneration = crypto.randomUUID();
      await saveBridgeSession(null);
      return { ok: true };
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
    case 'MATCH_FOR_URL':
      return suggestForUrl(msg.url);
    case 'ADD_ITEM': {
      const item = msg.item || {};
      if ((item.kind || 'login') === 'login') {
        const bridgeRes = await queryBridgeOrNull('save_credential', {
          title: item.title || '',
          url: item.url || '',
          username: item.username || '',
          password: item.password || '',
        });
        if (bridgeRes?.ok) return { ok: true, id: bridgeRes.id, source: 'desktop' };
      }
      return saveLocalItem(item);
    }
    case 'UPDATE_ITEM': {
      const bridgeRes = await queryBridgeOrNull('update_credential', {
        id: msg.id,
        password: msg.password,
        username: msg.username,
      });
      if (bridgeRes?.ok) return { ok: true, id: bridgeRes.id, source: 'desktop' };
      return updateLocalCredential(msg.id, msg.password, msg.username);
    }
    case 'GEN_PASSWORD':
      return { password: generateSecurePassword(msg.length || 18) };
    default:
      return { ok: false };
  }
}

async function handleContentMessage(msg, sender) {
  await localStorageReady;
  const senderUrl = sender.url;
  const origin = httpsOrigin(senderUrl);
  if (!origin) return { ok: false };

  switch (msg.type) {
    case 'CONTENT_QUERY_MATCHES':
      return suggestForUrl(senderUrl);
    case 'CONTENT_RESOLVE_FILL': {
      const isCurrentDocument = async () => {
        const frame = await chrome.webNavigation.getFrame({ tabId: sender.tab.id, frameId: 0 });
        return !!sender.documentId && frame?.documentId === sender.documentId &&
          httpsOrigin(frame.url) === origin;
      };
      if (!await isCurrentDocument()) return { ok: false };
      const result = await resolveFill(senderUrl, msg);
      return result.ok && await isCurrentDocument() ? result : { ok: false };
    }
    case 'CONTENT_GEN_PASSWORD':
      return { ok: true, password: generateSecurePassword(msg.length || 18) };
    case 'CONTENT_CHECK_SAVE_OR_UPDATE': {
      const current = await matchForUrl(senderUrl);
      if (current.locked) return { action: 'none' };
      return decideCredentialAction(
        {
          url: senderUrl,
          title: msg.title || new URL(origin).hostname,
          username: msg.username || '',
          password: msg.password || '',
        },
        current.logins || []
      );
    }
    case 'CONTENT_COMMIT_CREDENTIAL': {
      if (msg.action === 'update' && msg.id) {
        const bridgeRes = await queryBridgeOrNull('update_credential', {
          id: msg.id,
          password: msg.password || '',
          username: msg.username || '',
        });
        if (bridgeRes?.ok) return { ok: true, source: 'desktop' };
        return updateLocalCredential(msg.id, msg.password || '', msg.username || '');
      }
      if (msg.action === 'save') {
        const bridgeRes = await queryBridgeOrNull('save_credential', {
          title: msg.title || new URL(origin).hostname,
          url: origin,
          username: msg.username || '',
          password: msg.password || '',
        });
        if (bridgeRes?.ok) return { ok: true, source: 'desktop' };
        return saveLocalItem({
          kind: 'login',
          title: msg.title || new URL(origin).hostname,
          url: origin,
          username: msg.username || '',
          password: msg.password || '',
        });
      }
      return { ok: false };
    }
    case 'CONTENT_PASSKEY_LIST': {
      const rpId = (msg.rpId || '').trim().toLowerCase();
      if (!isValidRpIdForOrigin(rpId, senderUrl)) {
        return { ok: false, available: false, passkeys: [] };
      }
      const bridgeRes = await queryBridgeOrNull('passkey_list', {
        rpId,
        origin,
        allowCredentialIds: Array.isArray(msg.allowCredentials) ? msg.allowCredentials : [],
      });
      if (!bridgeRes || !bridgeRes.ok || bridgeRes.locked) {
        return {
          ok: true,
          available: false,
          locked: Boolean(bridgeRes?.locked),
          passkeys: [],
        };
      }
      return {
        ok: true,
        available: true,
        locked: false,
        passkeys: bridgeRes.passkeys || [],
      };
    }
    case 'CONTENT_PASSKEY_CREATE':
    case 'CONTENT_PASSKEY_GET': {
      const rpId = (msg.rpId || '').trim().toLowerCase();
      if (!isValidRpIdForOrigin(rpId, senderUrl) || typeof msg.challenge !== 'string' ||
          !Number.isSafeInteger(msg.deadline) || msg.deadline <= Date.now()) {
        return { ok: false, fallback: true };
      }
      const creating = msg.type === 'CONTENT_PASSKEY_CREATE';
      const result = await queryBridgeOrNull(creating ? 'passkey_create' : 'passkey_sign', {
        rpId,
        origin,
        challenge: msg.challenge,
        deadline: Math.min(msg.deadline, Date.now() + 25000),
        userHandle: msg.userHandle,
        username: msg.username,
        excludeCredentialIds: msg.excludeCredentials,
        credentialId: msg.credentialId,
      });
      if (result?.error === 'invalid_state') return { ok: false, errorName: 'InvalidStateError' };
      if (result?.ok && result.credential) {
        const credential = result.credential;
        return { ok: true, credential: creating ? {
          credentialId: credential.credentialId,
          clientDataJSON: credential.clientDataJSON,
          authenticatorData: credential.authenticatorData,
          attestationObject: credential.attestationObject,
          publicKeySpki: credential.publicKeySpki,
          publicKeyAlgorithm: credential.publicKeyAlgorithm,
        } : {
          credentialId: credential.credentialId,
          clientDataJSON: credential.clientDataJSON,
          authenticatorData: credential.authenticatorData,
          signature: credential.signature,
          userHandle: credential.userHandle,
        } };
      }
      return { ok: false, fallback: true };
    }
    default:
      return { ok: false };
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return false;

  if (sender.url === chrome.runtime.getURL('popup.html')) {
    queue = queue
      .then(() => handlePopupMessage(msg))
      .then(sendResponse, () => sendResponse({ ok: false }));
    return true;
  }

  if (sender.tab && sender.frameId === 0 && httpsOrigin(sender.url)) {
    queue = queue
      .then(() => handleContentMessage(msg, sender))
      .then(sendResponse, () => sendResponse({ ok: false }));
    return true;
  }

  return false;
});
