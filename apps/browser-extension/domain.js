export function httpsOrigin(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password
      ? url.origin
      : null;
  } catch {
    return null;
  }
}

export function matchCredentialUrl(pageUrl, itemUrl) {
  const pageOrigin = httpsOrigin(pageUrl);
  const storedUrl = typeof itemUrl === 'string' ? itemUrl.trim() : '';
  const itemOrigin = httpsOrigin(
    storedUrl.includes('://') ? storedUrl : `https://${storedUrl}`,
  );
  return { matched: pageOrigin !== null && pageOrigin === itemOrigin };
}
