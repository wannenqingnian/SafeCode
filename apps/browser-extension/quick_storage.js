const sessionKey = 'quickUnlockRecord';

export async function readQuickRecord() {
  const { [sessionKey]: record } = await chrome.storage.session.get(sessionKey);
  return record ?? null;
}

export function writeQuickRecord(record) {
  return chrome.storage.session.set({ [sessionKey]: record });
}

export function clearQuickRecord() {
  return chrome.storage.session.remove(sessionKey);
}

export function removeLegacyQuickStorage() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.deleteDatabase('safecode-quick-unlock');
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  });
}
