import { httpsOrigin } from './domain.js';

const unlockView = document.getElementById('unlock-view');
const vaultView = document.getElementById('vault-view');
const pwdInput = document.getElementById('master-pwd');
const errBox = document.getElementById('error');
const matchesBox = document.getElementById('matches');
const quickView = document.getElementById('quick-unlock-view');
const prefixInput = document.getElementById('quick-prefix');
const quickEnabled = document.getElementById('quick-enabled');
const quickDays = document.getElementById('quick-days');
const quickHint = document.getElementById('quick-hint');

async function getActiveTab() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs[0];
}

async function refresh() {
  const status = await chrome.runtime.sendMessage({ type: 'GET_STATUS' });
  quickView.hidden = !status.quickAvailable || status.unlocked;
  quickEnabled.checked = status.quickSettings?.enabled === true;
  quickDays.value = status.quickSettings?.days ?? 10;
  quickDays.disabled = !quickEnabled.checked;
  if (!status.unlocked) {
    unlockView.style.display = 'block';
    vaultView.style.display = 'none';
    return;
  }
  unlockView.style.display = 'none';
  vaultView.style.display = 'block';

  const tab = await getActiveTab();
  const origin = httpsOrigin(tab?.url);
  const frame = origin && Number.isInteger(tab?.id)
    ? await chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 }).catch(() => null)
    : null;
  const res = frame?.documentId && httpsOrigin(frame.url) === origin
    ? await chrome.runtime.sendMessage({ type: 'MATCH_FOR_URL', url: frame.url })
    : { matches: [] };
  matchesBox.replaceChildren();
  if (!res.matches || res.matches.length === 0) {
    matchesBox.innerHTML = '<div class="muted">当前网站暂无匹配凭据</div>';
    return;
  }
  for (const item of res.matches) {
    const row = document.createElement('div');
    row.className = 'item';
    const label = document.createElement('div');
    const title = document.createElement('strong');
    const username = document.createElement('div');
    title.textContent = item.title;
    username.className = 'muted';
    username.textContent = item.username;
    label.append(title, username);
    row.appendChild(label);
    const btn = document.createElement('button');
    btn.style.width = 'auto';
    btn.textContent = '填入';
    btn.onclick = async () => {
      try {
        const active = await getActiveTab();
        const current = await chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 });
        if (active?.id !== tab.id || current?.documentId !== frame.documentId ||
            httpsOrigin(current.url) !== origin) {
          throw new Error('Document changed');
        }
        const result = await chrome.tabs.sendMessage(tab.id, {
          type: 'FILL_CREDENTIALS',
          origin,
          username: item.username,
          password: item.password,
        }, { documentId: frame.documentId });
        if (result?.filled) window.close();
        else btn.textContent = '未找到登录表单';
      } catch {
        btn.disabled = true;
        btn.textContent = '页面已变化，请重新打开扩展';
      }
    };
    row.appendChild(btn);
    matchesBox.appendChild(row);
  }
}

document.getElementById('btn-unlock').onclick = async () => {
  errBox.textContent = '';
  const res = await chrome.runtime.sendMessage({
    type: 'UNLOCK_OR_INIT',
    password: pwdInput.value,
  });
  if (!res.ok) {
    errBox.textContent = '解锁失败，请检查主密码';
    return;
  }
  pwdInput.value = '';
  await refresh();
};

document.getElementById('btn-quick-unlock').onclick = async () => {
  const prefix = prefixInput.value;
  if (Array.from(prefix).length !== 4) return;
  prefixInput.value = '';
  const res = await chrome.runtime.sendMessage({ type: 'QUICK_UNLOCK', prefix });
  errBox.textContent = res.ok ? '' : '快捷解锁失败，请重试或输入完整主密码';
  await refresh();
  if (res.reminder) quickHint.textContent = '请记住保险库的完整主密码。';
};

async function saveQuickSettings() {
  const res = await chrome.runtime.sendMessage({
    type: 'SET_QUICK_UNLOCK',
    enabled: quickEnabled.checked,
    days: Number(quickDays.value),
  });
  quickHint.textContent = !res.ok
    ? '无法保存快捷解锁设置'
    : quickEnabled.checked && !res.armed
      ? '请使用至少八个字符的完整主密码重新解锁。'
      : '绑定当前浏览器配置，提醒不影响解锁。';
  await refresh();
}

quickEnabled.onchange = saveQuickSettings;
quickDays.onchange = saveQuickSettings;
prefixInput.onkeydown = (event) => {
  if (event.key === 'Enter') document.getElementById('btn-quick-unlock').click();
};

document.getElementById('btn-gen').onclick = async () => {
  const res = await chrome.runtime.sendMessage({ type: 'GEN_PASSWORD', length: 18 });
  document.getElementById('add-pwd').value = res.password;
};

document.getElementById('btn-save').onclick = async () => {
  const tab = await getActiveTab();
  await chrome.runtime.sendMessage({
    type: 'ADD_ITEM',
    item: {
      title: tab?.title || new URL(tab?.url || 'https://example.com').hostname,
      username: document.getElementById('add-user').value.trim(),
      password: document.getElementById('add-pwd').value,
      url: tab?.url || '',
    },
  });
  document.getElementById('add-user').value = '';
  document.getElementById('add-pwd').value = '';
  await refresh();
};

document.getElementById('btn-lock').onclick = async () => {
  await chrome.runtime.sendMessage({ type: 'LOCK' });
  await refresh();
};

refresh();
