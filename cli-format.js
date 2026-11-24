import { outsideValidatedPath } from './public/validation-path.js';

// Untrusted certificate fields must never emit terminal control sequences.
export const terminalText = value => String(value ?? '—').replace(/[\x00-\x1f\x7f-\x9f]/g, ' ');
const cn = subject => subject?.split('\n').find(part => part.startsWith('CN='))?.slice(3) || subject;

export function formatReport(result, { lang = 'de', color = false, width = 80, verbose = false } = {}) {
  const t = (de, en) => lang === 'de' ? de : en;
  const paint = (value, code) => color ? `\x1b[${code}m${value}\x1b[0m` : value;
  const lines = [];
  const add = value => {
    const clean = terminalText(value);
    const size = Math.max(20, Math.min(width, 100));
    for (let i = 0; i < clean.length; i += size) lines.push(clean.slice(i, i + size));
    if (!clean.length) lines.push('');
  };
  const section = title => { add(''); lines.push(paint(terminalText(title), '1;36')); };
  const row = (label, value) => add(`  ${label}: ${terminalText(value)}`);
  const c = result.connection || {};
  add(`TLS INSPECTOR  ·  ${result.domain}:${c.port || 443}`);
  add('─'.repeat(Math.max(20, Math.min(width, 100))));
  const passed = c.authorized && c.hostnameMatches && result.validity?.validNow;
  lines.push(paint(t(passed ? '✓ Zertifikatsprüfung bestanden' : '! Zertifikatsprüfung nicht bestanden', passed ? '✓ Certificate checks passed' : '! Certificate checks failed'), passed ? '32;1' : '33;1'));
  add(t('  Sperrstatus nicht geprüft.', '  Revocation status not checked.'));
  row(t('Dauer', 'Duration'), `${Math.round(result.durationMs || 0)} ms`);
  section(t('Verbindung', 'Connection'));
  row('IP', c.address);
  row('TLS', c.protocol);
  row('Cipher', c.cipher?.standardName || c.cipher?.name);
  row('ALPN', c.alpn);
  row(t('Schlüsselaushandlung', 'Key exchange'), c.ephemeralKey ? [c.ephemeralKey.name || c.ephemeralKey.type, c.ephemeralKey.size && `${c.ephemeralKey.size} bit`].filter(Boolean).join(' · ') : null);
  row(t('Hostname', 'Hostname'), c.hostnameMatches ? 'OK' : c.hostnameError);
  row(t('Vertrauenskette', 'Chain trust'), c.authorized ? 'OK' : c.authorizationError);
  if (c.verification) row('OpenSSL', `${c.verification.code} · ${c.verification.message} · ${t('Tiefe', 'depth')} ${c.verification.depth}`);
  if (c.errorCode) row(t('Fehler', 'Error'), c.errorCode);
  section(t('Zertifikatskette', 'Certificate chain'));
  for (const [index, cert] of (result.certificates || []).entries()) {
    add('');
    const role = index === 0 ? t('Serverzertifikat', 'Server certificate') : cert.selfSigned ? t('Root-CA', 'Root CA') : cert.intermediate ? 'Intermediate' : 'CA';
    const heading = `${index + 1}. ${terminalText(cn(cert.subject))} · ${role}`;
    lines.push(paint(heading, outsideValidatedPath(cert, result) ? '90' : '1'));
    row(t('Herkunft', 'Source'), cert.source === 'server' ? t('Vom Server gesendet', 'Sent by the server') : t('Lokal ergänzt · Truststore', 'Added locally · Trust store'));
    if (outsideValidatedPath(cert, result)) row(t('Pfad', 'Path'), t('Nicht im validierten Pfad', 'Not in the validated path'));
    row(t('Aussteller', 'Issuer'), cn(cert.issuer));
    row(t('Gültig von', 'Valid from'), new Date(cert.validFrom).toLocaleString(lang === 'de' ? 'de-DE' : 'en-GB'));
    row(t('Gültig bis', 'Valid until'), new Date(cert.validTo).toLocaleString(lang === 'de' ? 'de-DE' : 'en-GB'));
    row(t('Signatur', 'Signature'), cert.signatureAlgorithm);
    row(t('Schlüssel', 'Key'), [cert.publicKey?.type, cert.publicKey?.details?.namedCurve || cert.publicKey?.details?.modulusLength].filter(Boolean).join(' · '));
    if (index === 0) row(t('Validierungstyp', 'Validation type'), cert.validation?.type);
    if (cert.source === 'server' && cert.selfSigned && cert.ca) row('Truststore', cert.inTrustStore ? t('Enthalten', 'Present') : t('Nicht enthalten', 'Not present'));
    if (cert.issues?.length) row(t('Befunde', 'Findings'), cert.issues.join(', '));
    if (verbose) {
      row('Subject', cert.subject);
      row('SAN', cert.subjectAltName);
      row(t('Seriennummer', 'Serial number'), cert.serialNumber);
      row('SHA-256', cert.fingerprint256);
      row('EKU', cert.keyUsage?.join(', '));
      row('Policies', cert.validation?.policies?.join(', '));
    }
  }
  if (c.authorized && result.validatedChain?.length) {
    section(t('Von OpenSSL validierter Pfad', 'OpenSSL-validated path'));
    result.validatedChain.forEach((cert, index) => row(`${index + 1}`, cn(cert.subject)));
  }
  section(t('Prüfumfang', 'Scope'));
  row('CA-Bundle', result.trustStore);
  add(t('  Keine OCSP-/CRL- oder CT-Prüfung. Kein vollständiger TLS-Sicherheitsscan.', '  No OCSP/CRL or CT checks. Not a complete TLS security scan.'));
  return `${lines.join('\n')}\n`;
}
