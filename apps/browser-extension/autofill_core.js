/**
 * 纯函数表单字段分类器、银行卡有效期解析器与保存/更新凭据决策引擎（供 content.js 与单元测试共用）
 */

const EXCLUDED_KEYWORDS =
  /search|query|keyword|captcha|vcode|verify|otp|sms|comment|message|chat|reply|memo|note|coupon|promo|url|website|searchbox|搜索|查找|验证码|动态码|评论|聊天|留言|发送消息|备注/;

export function classifyField(meta = {}) {
  const tag = (meta.tagName || 'input').toLowerCase();
  const type = (meta.type || 'text').toLowerCase();
  const ac = (meta.autocomplete || '').toLowerCase().trim();
  const text = `${meta.name || ''} ${meta.id || ''} ${ac} ${meta.placeholder || ''} ${meta.ariaLabel || ''}`.toLowerCase();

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

  // 1. 明确的密码字段
  if (type === 'password' || ac === 'current-password' || ac === 'new-password') {
    if (ac === 'new-password' || /new.?pass|confirm|repeat|新密码|确认密码/.test(text)) {
      return { category: 'login', field: 'new-password' };
    }
    return { category: 'login', field: 'password' };
  }

  // 2. 排除非填充字段（搜索/聊天/验证码/备注/网址栏）
  if (EXCLUDED_KEYWORDS.test(text) && !ac.startsWith('cc-') && ac !== 'username') {
    return { category: 'ignored', field: 'ignored' };
  }

  // 3. 银行卡字段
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

  // 4. 登录账号字段
  if (
    ac === 'username' ||
    /user.?name|login|account|uid|账号|用户名|登录名/.test(text)
  ) {
    return { category: 'login', field: 'username' };
  }

  // 5. 身份信息字段（邮箱/手机号在存在密码框的表单中也可作为登录账号）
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

export function parseCardExpiry(raw) {
  const s = String(raw || '').trim();
  if (!s) return { month: '', year2: '', year4: '', formatted: '' };
  let m = s.match(/^(\d{1,2})\s*[\/\-]\s*(\d{2,4})$/);
  if (m) {
    const month = m[1].padStart(2, '0');
    const year4 = m[2].length === 2 ? `20${m[2]}` : m[2];
    const year2 = year4.slice(-2);
    return { month, year2, year4, formatted: `${month}/${year2}` };
  }
  m = s.match(/^(\d{4})\s*[\/\-]\s*(\d{1,2})$/);
  if (m) {
    const year4 = m[1];
    const year2 = year4.slice(-2);
    const month = m[2].padStart(2, '0');
    return { month, year2, year4, formatted: `${month}/${year2}` };
  }
  return { month: '', year2: '', year4: '', formatted: s };
}

/**
 * 判断用户提交或修改密码后，应提示「保存新凭据」「更新已有密码」还是「不提示」
 */
export function decideCredentialAction(submitted, existingLogins = []) {
  const password = typeof submitted?.password === 'string' ? submitted.password : '';
  const username = typeof submitted?.username === 'string' ? submitted.username.trim() : '';
  const url = typeof submitted?.url === 'string' ? submitted.url : '';
  const title = typeof submitted?.title === 'string' ? submitted.title.trim() : '';

  if (!password || !url) {
    return { action: 'none' };
  }

  const normUser = username.toLowerCase();
  let matched = existingLogins.find(
    (item) => (item.username || '').trim().toLowerCase() === normUser && normUser.length > 0
  );
  if (!matched && normUser.length === 0 && existingLogins.length === 1) {
    matched = existingLogins[0];
  }

  if (matched) {
    if (matched.password === password) {
      return { action: 'none' };
    }
    return {
      action: 'update',
      id: matched.id,
      title: matched.title || title,
      username: username || matched.username || '',
      password,
      url,
    };
  }

  return {
    action: 'save',
    title,
    username,
    password,
    url,
  };
}
