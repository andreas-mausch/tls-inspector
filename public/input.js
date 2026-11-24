// Only intercept complete HTTP(S) URLs. Other clipboard content keeps normal
// browser paste behavior and is validated by the backend on submission.
export function domainFromPastedUrl(value) {
  if (typeof value !== 'string' || value.length > 4096 || /[\s\\]/.test(value.trim())) return null;
  if (!/^https?:\/\//i.test(value.trim())) return null;
  try {
    const url = new URL(value.trim());
    if (url.username || url.password || (url.port && url.port !== '443')) return null;
    const domain = url.hostname.replace(/\.$/, '');
    if (domain.length > 253 || !domain.includes('.') || /^(?:\d+\.){3}\d+$/.test(domain) ||
      !domain.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return null;
    return domain;
  } catch { return null; }
}
