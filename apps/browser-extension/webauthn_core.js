const RP_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function isValidRpIdForOrigin(rpId, originUrl) {
  if (typeof rpId !== 'string' || typeof originUrl !== 'string') return false;
  let parsed;
  try {
    parsed = new URL(originUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:' || !parsed.hostname) return false;
  const host = parsed.hostname.toLowerCase();
  const rp = rpId.trim().toLowerCase();
  if (!rp || rp.length > 253 || !rp.includes('.')) return false;
  if (rp.split('.').some((label) => !RP_LABEL_RE.test(label))) return false;
  return host === rp || host.endsWith(`.${rp}`);
}
