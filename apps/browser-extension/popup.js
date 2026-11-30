import { httpsOrigin } from './domain.js';

const unlockView = document.getElementById('unlock-view');
const vaultView = document.getElementById('vault-view');
const pwdInput = document.getElementById('master-pwd');
const errBox = document.getElementById('error');
const matchesBox = document.getElementById('matches');
const cardsSection = document.getElementById('cards-section');
const cardsList = document.getElementById('cards-list');
const identitiesSection = document.getElementById('identities-section');
const identitiesList = document.getElementById('identities-list');
const quickView = document.getElementById('quick-unlock-view');
const prefixInput = document.getElementById('quick-prefix');
const quickEnabled = document.getElementById('quick-enabled');
const quickDays = document.getElementById('quick-days');
const quickHint = document.getElementById('quick-hint');

const bridgeBadge = document.getElementById('bridge-badge');
const bridgeDesc = document.getElementById('bridge-desc');
const bridgePairBox = document.getElementById('bridge-pair-box');
const pairingCodeInput = document.getElementById('pairing-code');
const btnPair = document.getElementById('btn-pair');
const btnUnpair = document.getElementById('btn-unpair');
const bridgeError = document.getElementById('bridge-error');
const sourceBadge = document.getElementById('source-badge');

async function getActiveTab() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs[0];
}

async function sendToActiveFrame(tab, frame, origin, payload) {
  const active = await getActiveTab();
  const current = await chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 });
  if (
    active?.id !== tab.id ||
    current?.documentId !== frame.documentId ||
    httpsOrigin(current.url) !== origin
  ) {
    throw new Error('Document changed');
  }
  return chrome.tabs.sendMessage(
    tab.id,
    { ...payload, origin },
    { documentId: frame.documentId }
  );
}

function renderFillRow(container, titleText, subtitleText, onFill) {
  const row = document.createElement('div');
  row.className = 'item';
  const label = document.createElement('div');
  const title = document.createElement('strong');
  const sub = document.createElement('div');
  title.textContent = titleText;
  sub.className = 'muted';
  sub.textContent = subtitleText;
  label.append(title, sub);
  row.appendChild(label);

  const btn = document.createElement('button');
  btn.style.width = 'auto';
  btn.textContent = '填入';
  btn.onclick = async () => {
    try {
      const result = await onFill();
      if (result?.filled) window.close();
      else btn.textContent = '未找到表单';
    } catch {
      btn.disabled = true;
      btn.textContent = '页面已变化';
    }
  };
  row.appendChild(btn);
  container.appendChild(row);
}

async function refresh() {
  const status = await chrome.runtime.sendMessage({ type: 'GET_STATUS' });
  const bridge = status.desktopBridge || {};

  if (bridge.paired && bridge.connected) {
    bridgeBadge.textContent = bridge.unlocked ? '已连接桌面端' : '桌面端已锁定';
    bridgeBadge.className = bridge.unlocked ? 'badge ok' : 'badge';
    bridgeDesc.textContent = bridge.unlocked
      ? `已通过 ECDH + AES-256-GCM 连接桌面端（共 ${bridge.itemCount || 0} 条）。`
      : '已连接桌面端，请在桌面端解锁 SafeCode 后使用。';
    bridgePairBox.style.display = 'none';
    btnUnpair.style.display = 'block';
  } else if (bridge.paired) {
    bridgeBadge.textContent = '桌面端未启动';
    bridgeBadge.className = 'badge';
    bridgeDesc.textContent = '未检测到运行中的桌面端，当前可解锁本地扩展库作为备用。';
    bridgePairBox.style.display = 'none';
    btnUnpair.style.display = 'block';
  } else {
    bridgeBadge.textContent = bridge.desktopReachable ? '发现桌面端' : '本地模式';
    bridgeBadge.className = 'badge';
    bridgeDesc.textContent =
      '在桌面端 SafeCode「设置 → 浏览器扩展互联」生成 6 位配对码即可共享全部保险库。';
    bridgePairBox.style.display = 'block';
    btnUnpair.style.display = 'none';
  }

  quickView.hidden = !status.quickAvailable || status.unlocked;
  quickEnabled.checked = status.quickSettings?.enabled === true;
  quickDays.value = status.quickSettings?.days ?? 10;
  quickDays.disabled = !quickEnabled.checked;

  if (!status.unlocked) {
    unlockView.style.display = bridge.connected ? 'none' : 'block';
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
    : { matches: [], logins: [], cards: [], identities: [], source: 'local' };

  sourceBadge.textContent = res.source === 'desktop' ? '桌面库' : '本地库';
  sourceBadge.className = res.source === 'desktop' ? 'badge ok' : 'badge';

  matchesBox.replaceChildren();
  const logins = res.logins || res.matches || [];
  if (logins.length === 0) {
    matchesBox.innerHTML = '<div class="muted">当前网站暂无匹配凭据</div>';
  } else {
    for (const item of logins) {
      renderFillRow(matchesBox, item.title || origin, item.username || '', () =>
        sendToActiveFrame(tab, frame, origin, {
          type: 'FILL_CREDENTIALS',
          username: item.username,
          password: item.password,
        })
      );
    }
  }

  cardsList.replaceChildren();
  const cards = res.cards || [];
  cardsSection.style.display = cards.length > 0 ? 'block' : 'none';
  for (const card of cards) {
    const tail = (card.cardNumber || '').slice(-4);
    renderFillRow(
      cardsList,
      card.title || card.bankName || '银行卡',
      `${card.cardholder || ''} ${tail ? `•••• ${tail}` : ''}`.trim(),
      () => sendToActiveFrame(tab, frame, origin, { type: 'FILL_CARD', card })
    );
  }

  identitiesList.replaceChildren();
  const identities = res.identities || [];
  identitiesSection.style.display = identities.length > 0 ? 'block' : 'none';
  for (const id of identities) {
    renderFillRow(
      identitiesList,
      id.fullName || id.title || '身份信息',
      id.email || id.phone || id.address || '',
      () => sendToActiveFrame(tab, frame, origin, { type: 'FILL_IDENTITY', identity: id })
    );
  }
}

btnPair.onclick = async () => {
  bridgeError.textContent = '';
  const res = await chrome.runtime.sendMessage({
    type: 'PAIR_DESKTOP',
    pairingCode: pairingCodeInput.value,
  });
  if (!res.ok) {
    bridgeError.textContent = res.error || '配对失败，请确认桌面端已开启桥接';
    return;
  }
  pairingCodeInput.value = '';
  await refresh();
};

btnUnpair.onclick = async () => {
  bridgeError.textContent = '';
  await chrome.runtime.sendMessage({ type: 'UNPAIR_DESKTOP' });
  await refresh();
};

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
      kind: 'login',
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
