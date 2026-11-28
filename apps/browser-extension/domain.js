/**
 * 防钓鱼域名严格匹配器：
 * - 拒绝在明文 HTTP 页面自动填充 HTTPS 凭据（localhost/127.0.0.1 除外）
 * - 基于主域匹配（支持常见二级公共后缀如 .co.uk / .com.cn）
 */
const MULTI_PART_TLDS = new Set([
  'co.uk', 'org.uk', 'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'com.hk', 'com.tw', 'co.jp', 'com.au', 'com.br',
]);

export function extractRegistrableDomain(hostname) {
  const host = (hostname || '').toLowerCase().replace(/\.$/, '');
  if (!host || host === 'localhost' || /^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    return host;
  }
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

export function matchCredentialUrl(pageUrlStr, itemUrlStr) {
  let pageUrl;
  let itemUrl;
  try {
    pageUrl = new URL(pageUrlStr);
    itemUrl = new URL(
      itemUrlStr.startsWith('http://') || itemUrlStr.startsWith('https://')
        ? itemUrlStr
        : `https://${itemUrlStr}`
    );
  } catch {
    return { matched: false, reason: 'invalid_url' };
  }

  const isLocal = pageUrl.hostname === 'localhost' || pageUrl.hostname === '127.0.0.1';
  if (itemUrl.protocol === 'https:' && pageUrl.protocol !== 'https:' && !isLocal) {
    return { matched: false, reason: 'scheme_downgrade_blocked' };
  }

  const pageHost = pageUrl.hostname.toLowerCase();
  const itemHost = itemUrl.hostname.toLowerCase();
  if (pageHost === itemHost) {
    return { matched: true, exact: true };
  }

  const pageReg = extractRegistrableDomain(pageHost);
  const itemReg = extractRegistrableDomain(itemHost);
  if (pageReg && pageReg === itemReg) {
    return { matched: true, exact: false, subdomainMismatch: true };
  }
  return { matched: false, reason: 'domain_mismatch' };
}
