import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';
import { normalizeTarget, InspectionError } from './lib.js';
import { domainFromPastedUrl } from './public/input.js';

export function normalizeCliTarget(input, allowPrivate = false) {
  if (!allowPrivate) return normalizeTarget(domainFromPastedUrl(input) || input);
  if (typeof input !== 'string' || input.length > 4096 || /[\s\\]/.test(input)) throw new InspectionError('INVALID_DOMAIN');
  let authority = input;
  if (/^https?:\/\//i.test(input)) {
    const url = new URL(input);
    if (url.username || url.password) throw new InspectionError('INVALID_DOMAIN');
    authority = input.slice(input.indexOf('://') + 3).split(/[/?#]/)[0];
  }
  let domain, portText;
  if (authority.startsWith('[')) {
    const match = authority.match(/^\[([^\]]+)\](?::(\d+))?$/);
    if (!match || isIP(match[1]) !== 6) throw new InspectionError('INVALID_DOMAIN');
    [, domain, portText] = match;
  } else if (isIP(authority) === 6) domain = authority;
  else {
    const parts = authority.split(':');
    if (parts.length > 2) throw new InspectionError('INVALID_DOMAIN');
    [domain, portText] = parts;
  }
  if (/[/?#@]/.test(domain)) throw new InspectionError('INVALID_DOMAIN');
  domain = isIP(domain) ? domain : domainToASCII(domain.toLowerCase().replace(/\.$/, ''));
  if (!domain || domain.length > 253 || (!isIP(domain) && !domain.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)))) throw new InspectionError('INVALID_DOMAIN');
  if (portText !== undefined && (!/^\d{1,5}$/.test(portText) || +portText < 1 || +portText > 65535)) throw new InspectionError('INVALID_PORT');
  return { domain, port: portText === undefined ? 443 : Number(portText) };
}
