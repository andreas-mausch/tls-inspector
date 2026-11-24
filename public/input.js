// Only intercept complete HTTP(S) URLs. Other clipboard content keeps normal
// browser paste behavior and is validated by the backend on submission.
export function domainFromPastedUrl(value) {
  if (typeof value !== 'string' || value.length > 4096 || /[\s\\]/.test(value.trim())) return null;
  if (!/^https?:\/\//i.test(value.trim())) return null;
  try {
    const url = new URL(value.trim());
    if (url.username || url.password) return null;
    const explicitPort = value.trim().match(/^https?:\/\/[^/?#]+:(\d+)(?:[/?#]|$)/i)?.[1];
    if (explicitPort && (Number(explicitPort) < 1 || Number(explicitPort) > 65535)) return null;
    const domain = url.hostname.replace(/\.$/, '');
    if (domain.length > 253 || !domain.includes('.') || /^(?:\d+\.){3}\d+$/.test(domain) ||
      !domain.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return null;
    return domain + (explicitPort && Number(explicitPort) !== 443 ? `:${Number(explicitPort)}` : '');
  } catch { return null; }
}
