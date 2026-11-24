import { domainToASCII } from 'node:url';
import { isIP } from 'node:net';

export function normalizeDomain(input) {
  if (typeof input !== 'string' || input.length > 253 || /[\s/:?#@\\]/.test(input.trim())) throw new Error('Bitte eine gültige Domain eingeben, ohne URL, Pfad oder Port.');
  const domain = domainToASCII(input.trim().replace(/\.$/, '').toLowerCase());
  if (!domain || isIP(domain) || !domain.includes('.') || !domain.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw new Error('Nur Domainnamen sind erlaubt, ohne https://, Pfad oder Port.');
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
  const type = policies.includes('2.23.140.1.1') ? 'EV' : policies.includes('2.23.140.1.2.2') ? 'OV' : policies.includes('2.23.140.1.2.1') ? 'DV' : 'Unbekannt';
  const descriptions = { DV: 'Domain Validation – Kontrolle über die Domain geprüft.', OV: 'Organization Validation – Organisation und Domain geprüft.', EV: 'Extended Validation – erweiterte Prüfung der Organisation.', Unbekannt: 'Keine eindeutige standardisierte DV-/OV-/EV-Policy gefunden. Eine Organisation im Subject allein ist kein Nachweis.' };
  return { type, description: descriptions[type], policies, evidence: type === 'Unbekannt' ? null : { DV: '2.23.140.1.2.1', OV: '2.23.140.1.2.2', EV: '2.23.140.1.1' }[type] };
}
