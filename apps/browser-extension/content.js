(() => {
  if (window !== window.top || location.protocol !== 'https:') return;

  const EXCLUDED_KEYWORDS =
    /search|query|keyword|captcha|vcode|verify|otp|sms|comment|message|chat|reply|memo|note|coupon|promo|url|website|searchbox|搜索|查找|验证码|动态码|评论|聊天|留言|发送消息|备注/;

  function classifyElement(el) {
    if (!el || el.disabled || el.readOnly) return { category: 'ignored', field: 'ignored' };
    const tag = (el.tagName || '').toLowerCase();
    if (tag !== 'input' && tag !== 'textarea' && tag !== 'select') {
      return { category: 'ignored', field: 'ignored' };
    }
    const type = (el.type || 'text').toLowerCase();
    const ac = (el.autocomplete || '').toLowerCase().trim();
    const text = `${el.name || ''} ${el.id || ''} ${ac} ${el.placeholder || ''} ${el.getAttribute('aria-label') || ''}`.toLowerCase();

    if (tag === 'textarea') {
      if (ac.includes('street-address') || /address|地址/.test(text)) {
        return { category: 'identity', field: 'id-address' };
      }
      return { category: 'ignored', field: 'ignored' };
    }
    if (
      ['hidden', 'submit', 'button', 'reset', 'checkbox', 'radio', 'file', 'image', 'range', 'color', 'date', 'search', 'url'].includes(type)
    ) {
      return { category: 'ignored', field: 'ignored' };
    }
    if (type === 'password' || ac === 'current-password' || ac === 'new-password') {
      if (ac === 'new-password' || /new.?pass|confirm|repeat|新密码|确认密码/.test(text)) {
        return { category: 'login', field: 'new-password' };
      }
      return { category: 'login', field: 'password' };
    }
    if (EXCLUDED_KEYWORDS.test(text) && !ac.startsWith('cc-') && ac !== 'username') {
      return { category: 'ignored', field: 'ignored' };
    }
    if (ac === 'cc-number' || /card.?num|cc.?num|cardno|卡号/.test(text)) {
      return { category: 'card', field: 'cc-number' };
    }
    if (ac === 'cc-csc' || /\b(cvv|cvc|csc)\b|security.?code|安全码/.test(text)) {
      return { category: 'card', field: 'cc-csc' };
    }
    if (ac === 'cc-exp-month' || /exp.?month|cc.?month|有效期月/.test(text)) {
      return { category: 'card', field: 'cc-exp-month' };
    }
    if (ac === 'cc-exp-year' || /exp.?year|cc.?year|有效期年/.test(text)) {
      return { category: 'card', field: 'cc-exp-year' };
    }
    if (ac === 'cc-exp' || /expir|cc.?exp|mm\s*\/\s*yy|有效期/.test(text)) {
      return { category: 'card', field: 'cc-exp' };
    }
    if (ac === 'cc-name' || /card.?holder|cc.?name|持卡人/.test(text)) {
      return { category: 'card', field: 'cc-name' };
    }
    if (ac === 'username' || /user.?name|login|account|uid|账号|用户名|登录名/.test(text)) {
      return { category: 'login', field: 'username' };
    }
    if (ac === 'email' || type === 'email' || /e-?mail|邮箱/.test(text)) {
      return { category: 'identity', field: 'id-email', alsoUsername: true };
    }
    if (ac === 'tel' || type === 'tel' || /phone|mobile|tel|手机|电话/.test(text)) {
      return { category: 'identity', field: 'id-tel', alsoUsername: true };
    }
    if (ac === 'name' || ac === 'given-name' || ac === 'family-name' || /full.?name|real.?name|姓名/.test(text)) {
      return { category: 'identity', field: 'id-name' };
    }
    if (ac === 'street-address' || ac === 'address-line1' || /address|街道|收货地址|地址/.test(text)) {
      return { category: 'identity', field: 'id-address' };
    }
    if (/id.?card|id.?num|identity.?num|身份证/.test(text)) {
      return { category: 'identity', field: 'id-number' };
    }
    return { category: 'ignored', field: 'ignored' };
  }

  function parseCardExpiry(raw) {
    const s = String(raw || '').trim();
    if (!s) return { month: '', year2: '', year4: '', formatted: '' };
    let m = s.match(/^(\d{1,2})\s*[\/\-]\s*(\d{2,4})$/);
    if (m) {
      const month = m[1].padStart(2, '0');
      const year4 = m[2].length === 2 ? `20${m[2]}` : m[2];
      return { month, year2: year4.slice(-2), year4, formatted: `${month}/${year4.slice(-2)}` };
    }
    m = s.match(/^(\d{4})\s*[\/\-]\s*(\d{1,2})$/);
    if (m) {
      const year4 = m[1];
      const month = m[2].padStart(2, '0');
      return { month, year2: year4.slice(-2), year4, formatted: `${month}/${year4.slice(-2)}` };
    }
    return { month: '', year2: '', year4: '', formatted: s };
  }

  function setNativeValue(el, value) {
    if (!el || value == null || value === '') return;
    const tag = (el.tagName || '').toLowerCase();
    if (tag === 'select') {
      const match = Array.from(el.options).find(
        (opt) => opt.value === value || opt.text.trim() === value || opt.value === String(Number(value))
      );
      if (match) {
        el.value = match.value;
        el.dispatchEvent(new Event('change', { bubbles: true }));
      }
      return;
    }
    const proto = tag === 'textarea' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
    if (setter) setter.call(el, value);
    else el.value = value;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }

  function visibleFormFields(scope) {
    const root = scope || document;
    return Array.from(root.querySelectorAll('input, textarea, select')).filter((el) => {
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0 && !el.disabled && !el.readOnly;
    });
  }

  function findLoginPair(anchorEl) {
    const scope = anchorEl?.form || document;
    const fields = visibleFormFields(scope).filter((el) => el.tagName === 'INPUT');
    const pwd = (anchorEl?.type === 'password' ? anchorEl : null) || fields.find((el) => el.type === 'password');
    let user = null;
    if (anchorEl && anchorEl.type !== 'password') {
      const cls = classifyElement(anchorEl);
      if (cls.field === 'username' || cls.alsoUsername) user = anchorEl;
    }
    if (!user) {
      user = fields.find((el) => {
        const cls = classifyElement(el);
        return cls.field === 'username' || cls.alsoUsername;
      });
    }
    if (!user && pwd) {
      const idx = fields.indexOf(pwd);
      for (let i = idx - 1; i >= 0; i--) {
        const t = (fields[i].type || 'text').toLowerCase();
        if (t === 'text' || t === 'email' || t === 'tel') {
          user = fields[i];
          break;
        }
      }
    }
    return { user, pwd };
  }

  function fillCardFields(card, anchorEl) {
    const scope = anchorEl?.form || document;
    const fields = visibleFormFields(scope);
    const exp = parseCardExpiry(card.expiry);
    let filled = false;
    for (const el of fields) {
      const cls = classifyElement(el);
      if (cls.category !== 'card') continue;
      if (cls.field === 'cc-number' && card.cardNumber) { setNativeValue(el, card.cardNumber); filled = true; }
      else if (cls.field === 'cc-name' && card.cardholder) { setNativeValue(el, card.cardholder); filled = true; }
      else if (cls.field === 'cc-exp' && exp.formatted) { setNativeValue(el, exp.formatted); filled = true; }
      else if (cls.field === 'cc-exp-month' && exp.month) { setNativeValue(el, exp.month); filled = true; }
      else if (cls.field === 'cc-exp-year' && (exp.year4 || exp.year2)) {
        setNativeValue(el, el.maxLength === 2 ? exp.year2 : exp.year4);
        filled = true;
      } else if (cls.field === 'cc-csc' && card.cvv) { setNativeValue(el, card.cvv); filled = true; }
    }
    return filled;
  }

  function fillIdentityFields(identity, anchorEl) {
    const scope = anchorEl?.form || document;
    const fields = visibleFormFields(scope);
    let filled = false;
    for (const el of fields) {
      const cls = classifyElement(el);
      if (cls.category !== 'identity') continue;
      if (cls.field === 'id-name' && identity.fullName) { setNativeValue(el, identity.fullName); filled = true; }
      else if (cls.field === 'id-email' && identity.email) { setNativeValue(el, identity.email); filled = true; }
      else if (cls.field === 'id-tel' && identity.phone) { setNativeValue(el, identity.phone); filled = true; }
      else if (cls.field === 'id-address' && identity.address) { setNativeValue(el, identity.address); filled = true; }
      else if (cls.field === 'id-number' && identity.idNumber) { setNativeValue(el, identity.idNumber); filled = true; }
    }
    return filled;
  }

  // ===== Closed Shadow DOM 内联填充菜单 =====
  let activeInput = null;
  let menuHost = null;
  let menuShadow = null;

  function closeInlineMenu() {
    if (menuHost) {
      menuHost.remove();
      menuHost = null;
      menuShadow = null;
    }
  }

  function createShadowHost() {
    const host = document.createElement('div');
    host.style.cssText = 'position:fixed;z-index:2147483647;top:0;left:0;pointer-events:none;';
    const shadow = host.attachShadow({ mode: 'closed' });
    document.documentElement.appendChild(host);
    return { host, shadow };
  }

  async function requestFill(reference) {
    const response = await chrome.runtime.sendMessage({
      ...reference,
      type: 'CONTENT_RESOLVE_FILL',
    });
    return response?.ok ? response.item : null;
  }

  async function showInlineMenu(inputEl) {
    const cls = classifyElement(inputEl);
    if (cls.category === 'ignored') return;
    activeInput = inputEl;

    let res;
    try {
      res = await chrome.runtime.sendMessage({ type: 'CONTENT_QUERY_MATCHES' });
    } catch {
      return;
    }
    if (!res || !inputEl.isConnected || activeInput !== inputEl) return;

    const hasPasswordInForm = Boolean(findLoginPair(inputEl).pwd);
    const isLoginTarget =
      cls.category === 'login' || (cls.alsoUsername && hasPasswordInForm);

    const rows = [];
    if (res.locked) {
      rows.push({ type: 'info', title: 'SafeCode 已锁定', subtitle: '点击浏览器右上角 SafeCode 图标解锁或配对桌面端' });
    } else {
      if (isLoginTarget) {
        for (const item of res.logins || []) {
          rows.push({
            type: 'login',
            title: item.title || location.hostname,
            subtitle: item.username || '点击填充密码',
            id: item.id,
          });
        }
        if (cls.field === 'password' || cls.field === 'new-password') {
          rows.push({
            type: 'generate',
            title: '生成并填入强密码',
            subtitle: '18 位随机安全密码',
          });
        }
      }
      if (cls.category === 'card') {
        for (const card of res.cards || []) {
          const tail = card.tail;
          rows.push({
            type: 'card',
            title: card.title || card.bankName || '银行卡',
            subtitle: `${tail ? `•••• ${tail}` : ''}`.trim(),
            id: card.id,
          });
        }
      }
      if (cls.category === 'identity') {
        for (const id of res.identities || []) {
          rows.push({
            type: 'identity',
            title: id.fullName || id.title || '身份信息',
            subtitle: '点击填充身份信息',
            id: id.id,
          });
        }
      }
    }

    if (rows.length === 0) {
      closeInlineMenu();
      return;
    }

    closeInlineMenu();
    const rect = inputEl.getBoundingClientRect();
    const { host, shadow } = createShadowHost();
    menuHost = host;
    menuShadow = shadow;

    const width = Math.max(260, Math.min(340, rect.width));
    const top = Math.min(window.innerHeight - 220, rect.bottom + 6);
    const left = Math.max(8, Math.min(window.innerWidth - width - 8, rect.left));

    const style = document.createElement('style');
    style.textContent = `
      .sc-menu {
        pointer-events: auto;
        position: fixed;
        top: ${top}px;
        left: ${left}px;
        width: ${width}px;
        max-height: 240px;
        overflow-y: auto;
        background: #ffffff;
        color: #0f172a;
        border: 1px solid #cbd5e1;
        border-radius: 12px;
        box-shadow: 0 12px 28px rgba(15, 23, 42, 0.18);
        font-family: system-ui, -apple-system, sans-serif;
        padding: 6px;
      }
      .sc-header {
        font-size: 11px;
        font-weight: 600;
        color: #2563eb;
        padding: 4px 8px 6px;
        border-bottom: 1px solid #f1f5f9;
        display: flex;
        justify-content: space-between;
      }
      .sc-item {
        width: 100%;
        text-align: left;
        background: transparent;
        border: none;
        border-radius: 8px;
        padding: 8px;
        cursor: pointer;
        display: block;
      }
      .sc-item:hover { background: #eff6ff; }
      .sc-title { font-size: 13px; font-weight: 600; color: #0f172a; }
      .sc-sub { font-size: 11px; color: #64748b; margin-top: 2px; }
    `;

    const box = document.createElement('div');
    box.className = 'sc-menu';
    const header = document.createElement('div');
    header.className = 'sc-header';
    header.textContent = res.source === 'desktop' ? 'SafeCode · 桌面保险库' : 'SafeCode · 快捷填充';
    box.appendChild(header);

    for (const row of rows) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sc-item';
      const t = document.createElement('div');
      t.className = 'sc-title';
      t.textContent = row.title;
      const s = document.createElement('div');
      s.className = 'sc-sub';
      s.textContent = row.subtitle;
      btn.append(t, s);

      btn.addEventListener('mousedown', async (ev) => {
        if (!ev.isTrusted || menuHost !== host) return;
        ev.preventDefault();
        ev.stopPropagation();
        if (row.type === 'generate') {
          const gen = await chrome.runtime.sendMessage({ type: 'CONTENT_GEN_PASSWORD', length: 18 });
          if (gen?.password) {
            setNativeValue(inputEl, gen.password);
            const scope = inputEl.form || document;
            const confirm = visibleFormFields(scope).find(
              (f) => f !== inputEl && f.type === 'password' && classifyElement(f).field === 'new-password'
            );
            if (confirm) setNativeValue(confirm, gen.password);
          }
        } else if (row.id) {
          try {
            const item = await requestFill({
              id: row.id, kind: row.type, generation: res.generation, source: res.source,
            });
            if (!item || !inputEl.isConnected ||
                menuHost !== host || activeInput !== inputEl) return;
            fillSelected(row.type, item, inputEl);
          } catch {
            // The extension or document may have been replaced.
          } finally {
            if (menuHost === host) closeInlineMenu();
          }
        }
        if (menuHost === host) closeInlineMenu();
      });
      box.appendChild(btn);
    }

    shadow.append(style, box);
  }

  document.addEventListener('focusin', (e) => {
    const target = e.target;
    if (target instanceof HTMLElement && classifyElement(target).category !== 'ignored') {
      showInlineMenu(target);
    } else {
      closeInlineMenu();
    }
  });

  document.addEventListener('mousedown', (e) => {
    if (e.target !== activeInput) {
      closeInlineMenu();
    }
  });
  window.addEventListener('scroll', closeInlineMenu, true);

  // ===== 登录后提示保存 & 改密后提示更新（Closed Shadow DOM 横幅）=====
  let bannerHost = null;
  let lastCheckedKey = '';

  function closeSaveBanner() {
    if (bannerHost) {
      bannerHost.remove();
      bannerHost = null;
    }
  }

  function showSaveOrUpdateBanner(decision) {
    closeSaveBanner();
    const { host, shadow } = createShadowHost();
    bannerHost = host;

    const style = document.createElement('style');
    style.textContent = `
      .sc-banner {
        pointer-events: auto;
        position: fixed;
        top: 16px;
        right: 16px;
        width: 320px;
        background: #ffffff;
        color: #0f172a;
        border: 1px solid #cbd5e1;
        border-radius: 14px;
        box-shadow: 0 14px 36px rgba(15, 23, 42, 0.22);
        font-family: system-ui, -apple-system, sans-serif;
        padding: 14px;
      }
      .sc-b-title { font-size: 14px; font-weight: 700; margin-bottom: 4px; }
      .sc-b-desc { font-size: 12px; color: #475569; margin-bottom: 12px; word-break: break-all; }
      .sc-b-actions { display: flex; justify-content: flex-end; gap: 8px; }
      button {
        border: none;
        border-radius: 8px;
        padding: 7px 12px;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
      }
      .sc-cancel { background: #e2e8f0; color: #334155; }
      .sc-ok { background: #2563eb; color: #ffffff; }
    `;

    const isUpdate = decision.action === 'update';
    const card = document.createElement('div');
    card.className = 'sc-banner';

    const title = document.createElement('div');
    title.className = 'sc-b-title';
    title.textContent = isUpdate ? '更新 SafeCode 中保存的密码？' : '保存到 SafeCode？';

    const desc = document.createElement('div');
    desc.className = 'sc-b-desc';
    desc.textContent = isUpdate
      ? `检测到 ${location.hostname}（${decision.username || decision.title}）的密码已变化。`
      : `将 ${location.hostname}${decision.username ? `（${decision.username}）` : ''} 加密保存到保险库。`;

    const actions = document.createElement('div');
    actions.className = 'sc-b-actions';

    const btnCancel = document.createElement('button');
    btnCancel.className = 'sc-cancel';
    btnCancel.textContent = '暂不';
    btnCancel.onclick = closeSaveBanner;

    const btnOk = document.createElement('button');
    btnOk.className = 'sc-ok';
    btnOk.textContent = isUpdate ? '更新密码' : '保存';
    btnOk.onclick = async () => {
      btnOk.disabled = true;
      btnOk.textContent = '保存中...';
      await chrome.runtime.sendMessage({
        type: 'CONTENT_COMMIT_CREDENTIAL',
        action: decision.action,
        id: decision.id,
        title: decision.title || document.title || location.hostname,
        username: decision.username || '',
        password: decision.password,
      });
      closeSaveBanner();
    };

    actions.append(btnCancel, btnOk);
    card.append(title, desc, actions);
    shadow.append(style, card);
  }

  async function inspectCandidateCredentials(scope) {
    const { user, pwd } = findLoginPair(scope instanceof HTMLFormElement ? scope.querySelector('input[type="password"]') : null);
    if (!pwd || !pwd.value) return;
    const username = user?.value?.trim() || '';
    const password = pwd.value;
    const key = `${location.origin}|${username}|${password.length}`;
    if (key === lastCheckedKey) return;
    lastCheckedKey = key;

    try {
      const decision = await chrome.runtime.sendMessage({
        type: 'CONTENT_CHECK_SAVE_OR_UPDATE',
        title: document.title || location.hostname,
        username,
        password,
      });
      if (decision && (decision.action === 'save' || decision.action === 'update')) {
        showSaveOrUpdateBanner(decision);
      }
    } catch {
      // ignore if extension context reloaded
    }
  }

  document.addEventListener('submit', (e) => {
    inspectCandidateCredentials(e.target);
  }, true);

  document.addEventListener('click', (e) => {
    const btn = e.target instanceof Element ? e.target.closest('button, input[type="submit"]') : null;
    if (!btn) return;
    const label = `${btn.textContent || ''} ${btn.value || ''}`.toLowerCase();
    if (/login|sign.?in|submit|save|update|confirm|登录|提交|保存|修改|确认/.test(label)) {
      inspectCandidateCredentials(btn.form || document);
    }
  }, true);

  function fillSelected(kind, item, input) {
    if (kind === 'card') return fillCardFields(item, input);
    if (kind === 'identity') return fillIdentityFields(item, input);
    if (kind !== 'login') return false;
    const { user, pwd } = findLoginPair(input);
    if (user && item.username) setNativeValue(user, item.username);
    if (pwd && item.password) setNativeValue(pwd, item.password);
    return Boolean((user && item.username) || (pwd && item.password));
  }

  // The popup sends a selection, never its own copy of a credential.
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id || msg?.origin !== location.origin ||
        msg.type !== 'FILL_SELECTION') return false;
    requestFill(msg.selection).then(
      (item) => sendResponse({ filled: item ? fillSelected(msg.selection.kind, item, activeInput) : false }),
      () => sendResponse({ filled: false }),
    );
    return true;
  });

  // --- WebAuthn / Passkey 桥接与 Closed Shadow DOM 确认弹层 ---
  const WEBAUTHN_REQ_TYPE = 'SAFECODE_WEBAUTHN_REQ_V1';
  const WEBAUTHN_RES_TYPE = 'SAFECODE_WEBAUTHN_RES_V1';
  let passkeyHost = null;

  function closePasskeyModal() {
    if (passkeyHost) {
      passkeyHost.remove();
      passkeyHost = null;
    }
  }

  function showPasskeyCreatePrompt({ rpId, rpName, username }) {
    return new Promise((resolve) => {
      closePasskeyModal();
      passkeyHost = document.createElement('div');
      passkeyHost.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483647;';
      const shadow = passkeyHost.attachShadow({ mode: 'closed' });
      const style = document.createElement('style');
      style.textContent = `
        .sc-pk { width: 340px; background: #0f172a; color: #f8fafc; border-radius: 14px;
          padding: 16px; box-shadow: 0 18px 40px rgba(0,0,0,0.35); border: 1px solid #334155;
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; font-size: 13px; }
        .sc-pk-badge { display: inline-block; font-size: 11px; color: #38bdf8; font-weight: 600; margin-bottom: 6px; }
        .sc-pk-title { font-weight: 700; font-size: 15px; margin-bottom: 6px; }
        .sc-pk-desc { color: #cbd5e1; line-height: 1.45; margin-bottom: 14px; }
        .sc-pk-actions { display: flex; justify-content: flex-end; gap: 8px; }
        button { border: 0; border-radius: 8px; padding: 8px 12px; cursor: pointer; font-size: 12px; font-weight: 600; }
        .sc-pk-fallback { background: #1e293b; color: #cbd5e1; }
        .sc-pk-ok { background: #2563eb; color: #ffffff; }
      `;
      const card = document.createElement('div');
      card.className = 'sc-pk';

      const badge = document.createElement('div');
      badge.className = 'sc-pk-badge';
      badge.textContent = 'SafeCode 可同步通行密钥';

      const title = document.createElement('div');
      title.className = 'sc-pk-title';
      title.textContent = `为 ${rpName || rpId} 创建通行密钥？`;

      const desc = document.createElement('div');
      desc.className = 'sc-pk-desc';
      desc.textContent = `账号：${username || rpId}（域名 ${rpId}）。选择保存后，请切换到 SafeCode 桌面端验证主密码。`;

      const actions = document.createElement('div');
      actions.className = 'sc-pk-actions';

      const finish = (accepted) => {
        closePasskeyModal();
        resolve(accepted);
      };

      const btnFallback = document.createElement('button');
      btnFallback.className = 'sc-pk-fallback';
      btnFallback.textContent = '改用系统设备';
      btnFallback.onclick = () => finish(false);

      const btnOk = document.createElement('button');
      btnOk.className = 'sc-pk-ok';
      btnOk.textContent = '保存到 SafeCode';
      btnOk.onclick = () => finish(true);

      actions.append(btnFallback, btnOk);
      card.append(badge, title, desc, actions);
      shadow.append(style, card);
      document.documentElement.appendChild(passkeyHost);
    });
  }

  function showPasskeySelectPrompt({ rpId, passkeys }) {
    return new Promise((resolve) => {
      closePasskeyModal();
      passkeyHost = document.createElement('div');
      passkeyHost.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483647;';
      const shadow = passkeyHost.attachShadow({ mode: 'closed' });
      const style = document.createElement('style');
      style.textContent = `
        .sc-pk { width: 340px; background: #0f172a; color: #f8fafc; border-radius: 14px;
          padding: 16px; box-shadow: 0 18px 40px rgba(0,0,0,0.35); border: 1px solid #334155;
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; font-size: 13px; }
        .sc-pk-badge { display: inline-block; font-size: 11px; color: #38bdf8; font-weight: 600; margin-bottom: 6px; }
        .sc-pk-title { font-weight: 700; font-size: 15px; margin-bottom: 10px; }
        .sc-pk-list { display: flex; flex-direction: column; gap: 6px; margin-bottom: 12px; max-height: 220px; overflow-y: auto; }
        .sc-pk-item { text-align: left; background: #1e293b; color: #f8fafc; border: 1px solid #334155;
          border-radius: 9px; padding: 10px 12px; cursor: pointer; }
        .sc-pk-item:hover { background: #2563eb; border-color: #3b82f6; }
        .sc-pk-user { font-weight: 600; font-size: 13px; }
        .sc-pk-sub { font-size: 11px; color: #cbd5e1; margin-top: 2px; }
        .sc-pk-actions { display: flex; justify-content: flex-end; }
        .sc-pk-fallback { border: 0; border-radius: 8px; padding: 7px 12px; cursor: pointer;
          font-size: 12px; font-weight: 600; background: #1e293b; color: #cbd5e1; }
      `;
      const card = document.createElement('div');
      card.className = 'sc-pk';

      const badge = document.createElement('div');
      badge.className = 'sc-pk-badge';
      badge.textContent = 'SafeCode 通行密钥登录';

      const title = document.createElement('div');
      title.className = 'sc-pk-title';
      title.textContent = `选择用于 ${rpId} 的通行密钥`;
      const description = document.createElement('div');
      description.textContent = '选择通行密钥后，请切换到 SafeCode 桌面端验证主密码。';

      const list = document.createElement('div');
      list.className = 'sc-pk-list';

      const finish = (selectedId) => {
        closePasskeyModal();
        resolve(selectedId);
      };

      for (const pk of passkeys) {
        const btn = document.createElement('button');
        btn.className = 'sc-pk-item';
        const u = document.createElement('div');
        u.className = 'sc-pk-user';
        u.textContent = pk.username || pk.title || rpId;
        const sub = document.createElement('div');
        sub.className = 'sc-pk-sub';
        sub.textContent = `${pk.title || rpId} · ${pk.rpId}`;
        btn.append(u, sub);
        btn.onclick = () => finish(pk.credentialId);
        list.appendChild(btn);
      }

      const actions = document.createElement('div');
      actions.className = 'sc-pk-actions';
      const btnFallback = document.createElement('button');
      btnFallback.className = 'sc-pk-fallback';
      btnFallback.textContent = '改用系统设备';
      btnFallback.onclick = () => finish(null);
      actions.appendChild(btnFallback);

      card.append(badge, title, description, list, actions);
      shadow.append(style, card);
      document.documentElement.appendChild(passkeyHost);
    });
  }

  window.addEventListener('message', async (event) => {
    if (event.source !== window || event.origin !== location.origin) return;
    const data = event.data;
    if (!data || data.type !== WEBAUTHN_REQ_TYPE || !data.requestId) return;

    const reply = (payload) => {
      window.postMessage(
        { type: WEBAUTHN_RES_TYPE, requestId: data.requestId, ...payload },
        location.origin
      );
    };

    try {
      const p = data.payload || {};
      if (data.action === 'create') {
        const probe = await chrome.runtime.sendMessage({
          type: 'CONTENT_PASSKEY_LIST',
          rpId: p.rpId,
          allowCredentials: p.excludeCredentials || [],
        });
        if (!probe || !probe.available) {
          reply({ fallback: true });
          return;
        }
        const confirmed = await showPasskeyCreatePrompt({
          rpId: p.rpId,
          rpName: p.rpName,
          username: p.username || p.displayName || '',
        });
        if (!confirmed) {
          reply({ fallback: true });
          return;
        }
        const created = await chrome.runtime.sendMessage({
          type: 'CONTENT_PASSKEY_CREATE',
          rpId: p.rpId,
          rpName: p.rpName,
          challenge: p.challenge,
          deadline: data.deadline,
          userHandle: p.userHandle,
          username: p.username || p.displayName || '',
          excludeCredentials: p.excludeCredentials || [],
        });
        if (created && created.ok && created.credential) {
          reply({ ok: true, credential: created.credential });
        } else if (created && created.errorName === 'InvalidStateError') {
          reply({ errorName: 'InvalidStateError' });
        } else {
          reply({ fallback: true });
        }
        return;
      }

      if (data.action === 'get') {
        const listed = await chrome.runtime.sendMessage({
          type: 'CONTENT_PASSKEY_LIST',
          rpId: p.rpId,
          allowCredentials: p.allowCredentials || [],
        });
        if (!listed || !listed.available || !(listed.passkeys || []).length) {
          reply({ fallback: true });
          return;
        }
        const selectedCredId = await showPasskeySelectPrompt({
          rpId: p.rpId,
          passkeys: listed.passkeys,
        });
        if (!selectedCredId) {
          reply({ fallback: true });
          return;
        }
        const signed = await chrome.runtime.sendMessage({
          type: 'CONTENT_PASSKEY_GET',
          rpId: p.rpId,
          challenge: p.challenge,
          deadline: data.deadline,
          credentialId: selectedCredId,
        });
        if (signed && signed.ok && signed.credential) {
          reply({ ok: true, credential: signed.credential });
        } else {
          reply({ fallback: true });
        }
        return;
      }

      reply({ fallback: true });
    } catch {
      reply({ fallback: true });
    }
  });
})();
