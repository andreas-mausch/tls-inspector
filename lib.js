import { domainToASCII } from 'node:url';
import { isIP } from 'node:net';

export class InspectionError extends Error {
  constructor(code) { super(code); this.code = code; }
}

export function normalizeDomain(input) {
  if (typeof input !== 'string' || input.length > 253 || /[\s/:?#@\\]/.test(input.trim())) throw new InspectionError('INVALID_DOMAIN');
  const domain = domainToASCII(input.trim().replace(/\.$/, '').toLowerCase());
  if (!domain || isIP(domain) || !domain.includes('.') || !domain.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw new InspectionError('INVALID_DOMAIN');
  }
  return domain;
}

// Only public IPv4 addresses are dialed. Pinning the resolved address prevents DNS rebinding.
export function isPublicIPv4(address) {
  if (isIP(address) !== 4) return false;
  const [a, b, c] = address.split('.').map(Number);
  return !(a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && (b === 168 || b === 0 || (b === 88 && c === 99) || (b === 2))) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113));
}

export function classifyPolicies(text) {
  const policies = [...new Set([...text.matchAll(/Policy:\s*(\d+(?:\.\d+)+)/g)].map(match => match[1]))];
  const type = policies.includes('2.23.140.1.1') ? 'EV' : policies.includes('2.23.140.1.2.2') ? 'OV' : policies.includes('2.23.140.1.2.1') ? 'DV' : 'UNKNOWN';
  return { type, policies, evidence: type === 'UNKNOWN' ? null : { DV: '2.23.140.1.2.1', OV: '2.23.140.1.2.2', EV: '2.23.140.1.1' }[type] };
}
