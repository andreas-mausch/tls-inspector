import { outsideValidatedPath } from './public/validation-path.js';
import { certificateDate } from './public/dates.js';
import Table from 'cli-table3';
import stringWidth from 'string-width';
import wrapAnsi from 'wrap-ansi';

// Untrusted certificate fields must never emit terminal control sequences.
export const terminalText = value => String(value ?? '—').replace(/[\x00-\x1f\x7f-\x9f]/g, ' ');
const cn = subject => subject?.split('\n').find(part => part.startsWith('CN='))?.slice(3) || subject;
const tableChars = Object.fromEntries(Object.keys(new Table().options.chars).map(key => [key, '']));
const table = (colWidths, cells, middle = '') => {
  const layout = new Table({ chars: { ...tableChars, middle }, colWidths,
    style: { 'padding-left': 0, 'padding-right': 0, head: [], border: [] },
    wordWrap: false });
  // Pre-wrap by terminal width: cli-table3's own wrapping can split Unicode.
  layout.push(cells.map((cell, index) => wrapAnsi(cell, colWidths[index], { hard: true, wordWrap: false, trim: false })));
  return layout.toString().split('\n').map(line => line.trimEnd()).join('\n');
};

export function formatReport(result, { lang = 'de', color = false, width = 80, verbose = false } = {}) {
  const t = (de, en) => lang === 'de' ? de : en;
  const paint = (value, code) => color ? `\x1b[${code}m${value}\x1b[0m` : value;
  const lines = [];
  const size = Math.max(20, Math.min(Number.isFinite(width) ? Math.floor(width) : 80, 160));
  let rows = [];
  let sharedLabelWidth = 0;
  const emit = (value, code) => lines.push(code ? paint(value, code) : value);
  const flushRows = () => {
    if (!rows.length) return;
    const labelWidth = Math.min(Math.max(sharedLabelWidth, ...rows.map(item => stringWidth(item.label) + 2)), Math.floor((size - 2) / 2));
    const render = (item, available) => table([labelWidth, available - labelWidth], [`${item.label}:`, item.value]);
    for (const item of rows) {
      for (const line of render(item, size - 2).split('\n')) emit('  ' + line, item.code);
    }
    rows = [];
  };
  const add = (value, code) => {
    flushRows();
    const clean = terminalText(value);
    for (const line of wrapAnsi(clean, size, { hard: true, wordWrap: false, trim: false }).split('\n')) emit(line, code);
  };
  const section = title => { add(''); add(title, '1;36'); };
  const row = (label, value, code) => rows.push({ label: terminalText(label), value: terminalText(value), code });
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
  add('─'.repeat(size));
  add(t('  Sperrstatus nicht geprüft.', '  Revocation status not checked.'));
  row(t('Dauer', 'Duration'), `${Math.round(result.durationMs || 0)} ms`);
  section(t('Zertifikatskette', 'Certificate chain'));
  const certificateLabels = {
    san: 'SAN', serial: t('Seriennummer', 'Serial number'), findings: t('Befunde', 'Findings'),
    source: t('Herkunft', 'Source'), path: t('Pfad', 'Path'), issuer: t('Aussteller', 'Issuer'),
    validFrom: t('Gültig von', 'Valid from'), validTo: t('Gültig bis', 'Valid until'),
    signature: t('Signatur', 'Signature'), key: t('Schlüssel', 'Key'),
    validation: t('Validierungstyp', 'Validation type'), trustStore: 'Truststore',
    subject: 'Subject', fingerprint: 'SHA-256', eku: 'EKU', policies: 'Policies'
  };
  sharedLabelWidth = Math.max(...Object.values(certificateLabels).map(label => stringWidth(label) + 2));
  for (const [index, cert] of (result.certificates || []).entries()) {
    add('');
    const role = index === 0 ? t('Serverzertifikat', 'Server certificate') : cert.selfSigned ? t('Root-CA', 'Root CA') : cert.intermediate ? 'Intermediate' : 'CA';
    const heading = `${index + 1}. ${terminalText(cn(cert.subject))} · ${role}`;
    add(heading, cert.issues?.length ? '31;1' : outsideValidatedPath(cert, result) ? '90' : '1');
    row(certificateLabels.san, cert.subjectAltName);
    row(certificateLabels.serial, cert.serialNumber);
    if (cert.issues?.length) row(certificateLabels.findings, cert.issues.join(', '), '31;1');
    row(certificateLabels.source, cert.source === 'server' ? t('Vom Server gesendet', 'Sent by the server') : t('Lokal ergänzt · Truststore', 'Added locally · Trust store'));
    if (outsideValidatedPath(cert, result)) row(certificateLabels.path, t('Nicht im validierten Pfad', 'Not in the validated path'));
    row(certificateLabels.issuer, cn(cert.issuer));
    row(certificateLabels.validFrom, certificateDate(cert.validFrom, lang === 'de' ? 'de-DE' : 'en-GB', now), cert.issues?.includes('NOT_YET_VALID') ? '31;1' : undefined);
    const daysRemaining = Math.ceil((Date.parse(cert.validTo) - now) / 86400000);
    row(certificateLabels.validTo, certificateDate(cert.validTo, lang === 'de' ? 'de-DE' : 'en-GB', now),
      cert.issues?.includes('EXPIRED') || Date.parse(cert.validTo) < now ? '31;1' : daysRemaining <= 14 ? '33;1' : undefined);
    row(certificateLabels.signature, cert.signatureAlgorithm);
    row(certificateLabels.key, [cert.publicKey?.type, cert.publicKey?.details?.namedCurve || cert.publicKey?.details?.modulusLength].filter(Boolean).join(' · '));
    if (index === 0) row(certificateLabels.validation, cert.validation?.type);
    if (cert.source === 'server' && cert.selfSigned && cert.ca) row(certificateLabels.trustStore, cert.inTrustStore ? t('Enthalten', 'Present') : t('Nicht enthalten', 'Not present'));
    if (verbose) {
      row(certificateLabels.subject, cert.subject);
      row(certificateLabels.fingerprint, cert.fingerprint256);
      row(certificateLabels.eku, cert.keyUsage?.join(', '));
      row(certificateLabels.policies, cert.validation?.policies?.join(', '));
    }
  }
  flushRows();
  sharedLabelWidth = 0;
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
  flushRows();
  return `${lines.join('\n')}\n`;
}
