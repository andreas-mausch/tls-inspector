import { outsideValidatedPath } from './public/validation-path.js';
import { certificateDate } from './public/dates.js';

// Untrusted certificate fields must never emit terminal control sequences.
export const terminalText = value => String(value ?? '—').replace(/[\x00-\x1f\x7f-\x9f]/g, ' ');
const cn = subject => subject?.split('\n').find(part => part.startsWith('CN='))?.slice(3) || subject;

export function formatReport(result, { lang = 'de', color = false, width = 80, verbose = false } = {}) {
  const t = (de, en) => lang === 'de' ? de : en;
  const paint = (value, code) => color ? `\x1b[${code}m${value}\x1b[0m` : value;
  const lines = [];
  const add = (value, code) => {
    const clean = terminalText(value);
    const size = Math.max(20, Math.min(width, 100));
    for (let i = 0; i < clean.length; i += size) lines.push(code ? paint(clean.slice(i, i + size), code) : clean.slice(i, i + size));
    if (!clean.length) lines.push('');
  };
  const section = title => { add(''); lines.push(paint(terminalText(title), '1;36')); };
  const row = (label, value, code) => add(`  ${label}: ${terminalText(value)}`, code);
  const c = result.connection || {};
  const now = result.checkedAt ? Date.parse(result.checkedAt) : Date.now();
  add(`TLS INSPECTOR  ·  ${result.domain}:${c.port || 443}`);
  const passed = c.authorized && c.hostnameMatches && result.validity?.validNow;
  const reasons = [...new Set([
    ...(c.hostnameMatches === false ? ['HOSTNAME_MISMATCH'] : []),
    ...(!c.authorized && c.authorizationError ? [c.authorizationError] : []),
    ...(c.errorCode ? [c.errorCode] : []),
    ...(!passed ? (result.certificates || []).flatMap(cert => cert.issues || []) : [])
  ])];
  const verdict = t(passed ? '✓ Zertifikatsprüfung bestanden' : '! Zertifikatsprüfung nicht bestanden', passed ? '✓ Certificate checks passed' : '! Certificate checks failed');
  add(`${verdict}${reasons.length ? ` · ${reasons.join(', ')}` : ''}`, passed ? '32;1' : '31;1');
  add('─'.repeat(Math.max(20, Math.min(width, 100))));
  add(t('  Sperrstatus nicht geprüft.', '  Revocation status not checked.'));
  row(t('Dauer', 'Duration'), `${Math.round(result.durationMs || 0)} ms`);
  section(t('Zertifikatskette', 'Certificate chain'));
  for (const [index, cert] of (result.certificates || []).entries()) {
    add('');
    const role = index === 0 ? t('Serverzertifikat', 'Server certificate') : cert.selfSigned ? t('Root-CA', 'Root CA') : cert.intermediate ? 'Intermediate' : 'CA';
    const heading = `${index + 1}. ${terminalText(cn(cert.subject))} · ${role}`;
    add(heading, cert.issues?.length ? '31;1' : outsideValidatedPath(cert, result) ? '90' : '1');
    row('CN', cn(cert.subject));
    row('SAN', cert.subjectAltName);
    if (cert.issues?.length) row(t('Befunde', 'Findings'), cert.issues.join(', '), '31;1');
    row(t('Herkunft', 'Source'), cert.source === 'server' ? t('Vom Server gesendet', 'Sent by the server') : t('Lokal ergänzt · Truststore', 'Added locally · Trust store'));
    if (outsideValidatedPath(cert, result)) row(t('Pfad', 'Path'), t('Nicht im validierten Pfad', 'Not in the validated path'));
    row(t('Aussteller', 'Issuer'), cn(cert.issuer));
    row(t('Gültig von', 'Valid from'), certificateDate(cert.validFrom, lang === 'de' ? 'de-DE' : 'en-GB', now), cert.issues?.includes('NOT_YET_VALID') ? '31;1' : undefined);
    row(t('Gültig bis', 'Valid until'), certificateDate(cert.validTo, lang === 'de' ? 'de-DE' : 'en-GB', now), cert.issues?.includes('EXPIRED') ? '31;1' : undefined);
    row(t('Signatur', 'Signature'), cert.signatureAlgorithm);
    row(t('Schlüssel', 'Key'), [cert.publicKey?.type, cert.publicKey?.details?.namedCurve || cert.publicKey?.details?.modulusLength].filter(Boolean).join(' · '));
    if (index === 0) row(t('Validierungstyp', 'Validation type'), cert.validation?.type);
    if (cert.source === 'server' && cert.selfSigned && cert.ca) row('Truststore', cert.inTrustStore ? t('Enthalten', 'Present') : t('Nicht enthalten', 'Not present'));
    if (verbose) {
      row('Subject', cert.subject);
      row(t('Seriennummer', 'Serial number'), cert.serialNumber);
      row('SHA-256', cert.fingerprint256);
      row('EKU', cert.keyUsage?.join(', '));
      row('Policies', cert.validation?.policies?.join(', '));
    }
  }
  if (c.authorized && result.validatedChain?.length) {
    section(t('Von OpenSSL validierter Pfad', 'OpenSSL-validated path'));
    result.validatedChain.forEach((cert, index) => {
      const invalid = cert.fingerprint256 && result.certificates?.some(item =>
        item.fingerprint256 === cert.fingerprint256 && item.issues?.length);
      row(`${index + 1}`, cn(cert.subject), invalid ? '31;1' : undefined);
    });
  }
  section(t('Prüfumfang', 'Scope'));
  row('CA-Bundle', result.trustStore);
  add(t('  Keine OCSP-/CRL- oder CT-Prüfung. Kein vollständiger TLS-Sicherheitsscan.', '  No OCSP/CRL or CT checks. Not a complete TLS security scan.'));
  section(t('Verbindung', 'Connection'));
  row('IP', c.address);
  row('TLS', c.protocol);
  row('Cipher', c.cipher?.standardName || c.cipher?.name);
  row('ALPN', c.alpn);
  row(t('Schlüsselaushandlung', 'Key exchange'), c.ephemeralKey ? [c.ephemeralKey.name || c.ephemeralKey.type, c.ephemeralKey.size && `${c.ephemeralKey.size} bit`].filter(Boolean).join(' · ') : null);
  row('Hostname', c.hostnameMatches ? 'OK' : c.hostnameError, c.hostnameMatches === false ? '31;1' : undefined);
  row(t('Vertrauenskette', 'Chain trust'), c.authorized ? 'OK' : c.authorizationError, c.authorized === false ? '31;1' : undefined);
  if (c.verification) row(t('OpenSSL-Kettenprüfung', 'OpenSSL chain verification'),
    c.verification.code === 0 ? 'OK' : `${c.verification.code} · ${c.verification.message} · ${t('Tiefe', 'depth')} ${c.verification.depth}`,
    c.verification.code ? '31;1' : undefined);
  if (c.errorCode) row(t('Fehler', 'Error'), c.errorCode, '31;1');
  return `${lines.join('\n')}\n`;
}
