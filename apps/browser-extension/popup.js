const unlockView = document.getElementById('unlock-view');
const vaultView = document.getElementById('vault-view');
const pwdInput = document.getElementById('master-pwd');
const errBox = document.getElementById('error');
const matchesBox = document.getElementById('matches');

async function getActiveTab() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs[0];
}

async function refresh() {
  const status = await chrome.runtime.sendMessage({ type: 'GET_STATUS' });
  if (!status.unlocked) {
    unlockView.style.display = 'block';
    vaultView.style.display = 'none';
    return;
  }
  unlockView.style.display = 'none';
  vaultView.style.display = 'block';

  const tab = await getActiveTab();
  const res = await chrome.runtime.sendMessage({
    type: 'MATCH_FOR_URL',
    url: tab?.url || '',
  });
  matchesBox.innerHTML = '';
  if (!res.matches || res.matches.length === 0) {
    matchesBox.innerHTML = '<div class="muted">当前网站暂无匹配凭据</div>';
    return;
  }
  for (const item of res.matches) {
    const row = document.createElement('div');
    row.className = 'item';
    row.innerHTML = `<div><strong>${item.title}</strong><div class="muted">${item.username}</div></div>`;
    const btn = document.createElement('button');
    btn.style.width = 'auto';
    btn.textContent = '填入';
    btn.onclick = async () => {
      if (tab?.id) {
        await chrome.tabs.sendMessage(tab.id, {
          type: 'FILL_CREDENTIALS',
          username: item.username,
          password: item.password,
        });
        window.close();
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
