import { domainToASCII } from 'node:url';
import { isIP } from 'node:net';

export class InspectionError extends Error {
  constructor(code) { super(code); this.code = code; }
}

export function normalizeDomain(input) {
  if (typeof input !== 'string' || input.length > 253 || /[\s/:?#@\\]/.test(input.trim())) throw new InspectionError('INVALID_DOMAIN');
  const domain = domainToASCII(input.trim().replace(/\.$/, '').toLowerCase());
  if (!domain || domain.length > 253 || isIP(domain) || !domain.includes('.') || !domain.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw new InspectionError('INVALID_DOMAIN');
  }
  return domain;
}

export function normalizeTarget(input) {
  if (typeof input !== 'string' || input.length > 259) throw new InspectionError('INVALID_DOMAIN');
  const parts = input.trim().split(':');
  if (parts.length > 2) throw new InspectionError('INVALID_DOMAIN');
  const domain = normalizeDomain(parts[0]);
  if (parts.length === 1) return { domain, port: 443 };
  if (!/^\d{1,5}$/.test(parts[1]) || Number(parts[1]) < 1 || Number(parts[1]) > 65535) throw new InspectionError('INVALID_PORT');
  return { domain, port: Number(parts[1]) };
}

// Only public addresses are dialed. Pinning resolved addresses prevents DNS rebinding.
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

function ipv6Number(address) {
  let normalized = address.toLowerCase();
  if (normalized.includes('.')) {
    const separator = normalized.lastIndexOf(':');
    const octets = normalized.slice(separator + 1).split('.').map(Number);
    normalized = `${normalized.slice(0, separator + 1)}${((octets[0] << 8) | octets[1]).toString(16)}:${((octets[2] << 8) | octets[3]).toString(16)}`;
  }
  const [left, right] = normalized.split('::');
  const start = left ? left.split(':') : [];
  const end = right ? right.split(':') : [];
  const parts = right === undefined ? start : [...start, ...Array(8 - start.length - end.length).fill('0'), ...end];
  return parts.reduce((value, part) => (value << 16n) | BigInt(`0x${part}`), 0n);
}

export function isPublicIPv6(address) {
  if (typeof address !== 'string' || address.includes('%') || isIP(address) !== 6) return false;
  const value = ipv6Number(address);
  const prefix = (base, length) => value >> BigInt(128 - length) === ipv6Number(base) >> BigInt(128 - length);
  // Conservatively allow ordinary global unicast only. This also excludes
  // mapped IPv4, NAT64, ULA, link-local, loopback, multicast and unspecified.
  if (!prefix('2000::', 3)) return false;
  return !prefix('2001::', 23) && !prefix('2001:db8::', 32) &&
    !prefix('2002::', 16) && !prefix('3ffe::', 16) && !prefix('3fff::', 20);
}

export function isPublicAddress(address) {
  return isPublicIPv4(address) || isPublicIPv6(address);
}

export function classifyPolicies(text) {
  const policies = [...new Set([...text.matchAll(/Policy:\s*(\d+(?:\.\d+)+)/g)].map(match => match[1]))];
  const type = policies.includes('2.23.140.1.1') ? 'EV' : policies.includes('2.23.140.1.2.2') ? 'OV' : policies.includes('2.23.140.1.2.1') ? 'DV' : 'UNKNOWN';
  return { type, policies, evidence: type === 'UNKNOWN' ? null : { DV: '2.23.140.1.2.1', OV: '2.23.140.1.2.2', EV: '2.23.140.1.1' }[type] };
}
