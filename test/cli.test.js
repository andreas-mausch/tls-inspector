import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import stringWidth from 'string-width';
import { formatReport, terminalText } from '../cli-format.js';
import { normalizeCliTarget } from '../cli-target.js';
import { resolvePublicAddresses } from '../network.js';

const cli = args => spawnSync(process.execPath, ['cli.js', ...args], { cwd: new URL('..', import.meta.url), encoding: 'utf8' });
test('private CLI targets require explicit opt-in and support ports and IPv6', () => {
  for (const input of ['localhost', 'nas', '192.168.1.2:8443', '[::1]:443']) assert.throws(() => normalizeCliTarget(input));
  assert.deepEqual(normalizeCliTarget('localhost:8443', true), { domain: 'localhost', port: 8443 });
  assert.deepEqual(normalizeCliTarget('https://192.168.1.2:8443/path', true), { domain: '192.168.1.2', port: 8443 });
  assert.deepEqual(normalizeCliTarget('https://[::1]:8443/', true), { domain: '::1', port: 8443 });
  assert.deepEqual(normalizeCliTarget('::1', true), { domain: '::1', port: 443 });
  for (const input of ['https://user:pass@localhost', 'localhost:0', 'localhost:', 'localhost:65536', 'ftp://localhost', 'bad/name']) assert.throws(() => normalizeCliTarget(input, true));
});
test('private resolution uses the OS resolver but does not loosen the default policy', async () => {
  assert.deepEqual(await resolvePublicAddresses('127.0.0.1', { allowPrivate: true }), [{ address: '127.0.0.1', family: 4 }]);
  const addresses = await resolvePublicAddresses('nas', { allowPrivate: true, lookupLocal: async () => [{ address: '192.168.1.2', family: 4 }] });
  assert.equal(addresses[0].address, '192.168.1.2');
  await assert.rejects(resolvePublicAddresses('nas.example', { lookup4: async () => ['192.168.1.2'], lookup6: async () => [] }), { code: 'BLOCKED_TARGET' });
});
test('CLI help requires no native library and explains exit codes', () => {
  const result = cli(['--help']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /Exit codes/);
  assert.equal(result.stderr, '');
});
test('CLI rejects invalid arguments and private targets with JSON errors', () => {
  for (const args of [['--json'], ['example.com', '--lang', 'fr', '--json'], ['127.0.0.1', '--json'], ['https://user:pass@example.com', '--json']]) {
    const result = cli(args);
    assert.equal(result.status, 2);
    assert.ok(JSON.parse(result.stdout).error.code);
  }
});
test('terminal report preserves provenance and successful-path semantics in both languages', () => {
  const cert = { subject: 'CN=Root', issuer: 'CN=Other', source: 'server', fingerprint256: 'sent', intermediate: true, validFrom: '2026-01-01', validTo: '2030-01-01' };
  const result = { domain: 'example.com', connection: { authorized: true, hostnameMatches: true, protocol: 'TLSv1.3' }, validity: { validNow: true }, certificates: [cert, cert], validatedChain: [{ subject: 'CN=Root', fingerprint256: 'local' }] };
  for (const lang of ['de', 'en']) {
    const report = formatReport(result, { lang, verbose: true });
    assert.match(report, /Nicht im validierten Pfad|Not in the validated path/);
    assert.match(report, /Sperrstatus nicht geprüft|Revocation status not checked/);
    assert.ok(!report.includes('\x1b'));
    const failed = formatReport({ ...result, connection: { authorized: false } }, { lang });
    assert.doesNotMatch(failed, /Nicht im validierten Pfad|Not in the validated path/);
  }
  assert.equal(terminalText('evil\x1b[2J\r\nname'), 'evil [2J  name');
});

test('CLI puts red failure reasons on line two and shows the CN only in the heading', () => {
  const result = {
    domain: 'wrong.host.badssl.com',
    connection: { authorized: true, hostnameMatches: false, protocol: 'TLSv1.2' },
    validity: { validNow: false },
    certificates: [{ subject: 'CN=*.badssl.com', subjectAltName: 'DNS:*.badssl.com, DNS:badssl.com', serialNumber: '0123ABCD',
      validFrom: '2020-01-01', validTo: '2021-01-01', issues: ['HOSTNAME_MISMATCH', 'EXPIRED'] }]
  };
  const report = formatReport(result, { color: true });
  const lines = report.split('\n');
  assert.match(lines[0], /^TLS INSPECTOR/);
  assert.match(lines[1], /\x1b\[31;1m.*HOSTNAME_MISMATCH/);
  assert.match(report, /1\. \*\.badssl.com · Serverzertifikat/);
  assert.doesNotMatch(report, /  CN:/);
  assert.match(report, /SAN: +DNS:\*\.badssl.com, DNS:badssl.com/);
  assert.match(report, /Seriennummer: +0123ABCD/);
  assert.match(formatReport(result, { lang: 'en' }), /Serial number: +0123ABCD/);
  assert.match(report, /\x1b\[31;1m  Befunde: +HOSTNAME_MISMATCH, EXPIRED/);
  assert.match(report, /\x1b\[31;1m  Gültig bis:/);
  assert.ok(report.indexOf('Verbindung') > report.indexOf('Zertifikatskette'));
  assert.ok(!formatReport(result).includes('\x1b'));
});

test('CLI validity dates include localized relative distances', () => {
  const result = { domain: 'example.com', checkedAt: '2026-01-15T12:00:00Z',
    certificates: [{ subject: 'CN=example.com', validFrom: '2024-01-15T12:00:00Z', validTo: '2028-01-15T12:00:00Z' }] };
  const german = formatReport(result, { width: 120 });
  assert.match(german, /Gültig von:.*\(vor 2 Jahren\)/);
  assert.match(german, /Gültig bis:.*\(in 2 Jahren\)/);
  const english = formatReport(result, { lang: 'en', width: 120 });
  assert.match(english, /Valid from:.*\(2 years ago\)/);
  assert.match(english, /Valid until:.*\(in 2 years\)/);
  for (const [issue, label] of [['NOT_YET_VALID', 'Valid from'], ['EXPIRED', 'Valid until']]) {
    const colored = formatReport({ ...result, certificates: [{ ...result.certificates[0], issues: [issue] }] },
      { lang: 'en', width: 120, color: true });
    const validity = colored.split('\n').find(line => line.includes(`${label}:`));
    assert.ok(validity.startsWith(`\x1b[31;1m  ${label}:`));
    assert.equal((validity.match(/\x1b\[31;1m/g) || []).length, 1);
    assert.equal(validity.replace(/\x1b\[[\d;]+m/g, ''), english.split('\n').find(line => line.includes(`${label}:`)));
  }
});

test('validated path highlights certificates with findings by exact fingerprint', () => {
  const result = { domain: 'wrong.host.badssl.com', connection: { authorized: true, hostnameMatches: false },
    certificates: [{ subject: 'CN=*.badssl.com', fingerprint256: 'leaf', issues: ['HOSTNAME_MISMATCH'],
      validFrom: '2026-01-01', validTo: '2027-01-01' }],
    validatedChain: [{ subject: 'CN=*.badssl.com', fingerprint256: 'leaf' },
      { subject: 'CN=*.badssl.com', fingerprint256: 'different' }] };
  const path = formatReport(result, { color: true }).split('Von OpenSSL validierter Pfad')[1];
  assert.match(path, /\x1b\[31;1m  1: \*\.badssl.com\x1b\[0m/);
  assert.doesNotMatch(path, /\x1b\[31;1m  2:/);
  assert.ok(!formatReport(result).includes('\x1b'));
});

test('OpenSSL verification shows OK on success and code and depth only on failure', () => {
  const result = { domain: 'example.com', connection: { verification: { code: 0, message: 'ok', depth: 0 } } };
  const success = formatReport(result);
  assert.match(success, /OpenSSL-Kettenprüfung: +OK/);
  assert.doesNotMatch(success, /Tiefe 0|OpenSSL: 0/);
  assert.match(formatReport(result, { lang: 'en' }), /OpenSSL chain verification: +OK/);
  result.connection.verification = { code: 10, message: 'certificate has expired', depth: 1 };
  assert.match(formatReport(result, { color: true }), /\x1b\[31;1m  OpenSSL-Kettenprüfung: +10 · certificate has expired · Tiefe 1/);
  assert.match(formatReport(result, { lang: 'en' }), /OpenSSL chain verification: +10 · certificate has expired · depth 1/);
});

test('partial handshake failure reports highlight the verdict and error in red', () => {
  const partial = { domain: 'dh480.badssl.com', connection: {
    handshakeComplete: false, errorCode: 'TLS_DH_TOO_SMALL', port: 443
  }, certificates: [] };
  const report = formatReport(partial, { color: true });
  assert.match(report.split('\n')[1], /\x1b\[31;1m! Zertifikatsprüfung nicht bestanden · TLS_DH_TOO_SMALL\x1b\[0m/);
  assert.match(report, /\x1b\[31;1m  Fehler: +TLS_DH_TOO_SMALL\x1b\[0m/);
  assert.ok(!formatReport(partial, { color: false }).includes('\x1b'));
});

test('report aligns labels and keeps one field per line at every width', () => {
  const result = { domain: 'example.com', connection: { address: '1.1.1.1', protocol: 'TLSv1.3',
    cipher: { name: 'TLS_AES_128_GCM_SHA256' }, alpn: 'h2' } };
  for (const lang of ['de', 'en']) {
    const narrow = formatReport(result, { lang, width: 80 });
    const wide = formatReport(result, { lang, width: 120 });
    assert.match(narrow, /  IP: +1\.1\.1\.1\n  TLS: +TLSv1\.3/);
    assert.match(wide, /  IP: +1\.1\.1\.1\n  TLS: +TLSv1\.3/);
    assert.match(wide, /  Cipher: +TLS_AES_128_GCM_SHA256\n  ALPN: +h2/);
    for (const report of [narrow, wide]) {
      const line = report.split('\n').find(value => value.startsWith('  IP:'));
      assert.equal(line.indexOf('1.1.1.1'), report.split('\n').find(value => value.startsWith('  Cipher:')).indexOf('TLS_AES'));
    }
  }
});

test('report wraps long values with aligned continuation lines without losing data', () => {
  const san = 'DNS:example.com, DNS:' + 'a'.repeat(120) + '.example.com';
  const result = { domain: 'example.com', certificates: [{ subject: 'CN=example.com', subjectAltName: san,
    validFrom: '2026-01-01', validTo: '2027-01-01' }] };
  for (const width of [20, 40, 80, 100, 160]) {
    const report = formatReport(result, { lang: 'en', width });
    const lines = report.split('\n');
    assert.ok(lines.every(line => Array.from(line).length <= width));
    const start = lines.findIndex(line => line.startsWith('  SAN:'));
    const valueColumn = lines[start].indexOf('DNS:');
    const chunks = [lines[start].slice(valueColumn)];
    for (let i = start + 1; i < lines.length && lines[i].startsWith(' '.repeat(valueColumn)); i++) {
      chunks.push(lines[i].slice(valueColumn));
    }
    assert.equal(chunks.join(''), san);
  }
});

test('report colors failed fields independently and sanitizes terminal controls', () => {
  const result = { domain: 'example.com', connection: { authorized: false, hostnameMatches: true,
    address: '1.1.1.1', protocol: 'TLSv1.3', authorizationError: 'UNTRUSTED',
    verification: { code: 0 } } };
  const colored = formatReport(result, { lang: 'en', width: 120, color: true });
  assert.match(colored, /\x1b\[31;1m  Chain trust: +UNTRUSTED\x1b\[0m\n  OpenSSL chain verification: +OK/);
  assert.equal(colored.replace(/\x1b\[[\d;]+m/g, ''), formatReport(result, { lang: 'en', width: 120 }));
  result.connection.address = 'evil\x1b[2J\nname';
  assert.ok(!formatReport(result, { lang: 'en', width: 120 }).includes('\x1b'));
});

test('report keeps validated paths in order and wraps labels on very narrow terminals', () => {
  const result = { domain: 'example.com', connection: { authorized: true, verification: { code: 0 } },
    validatedChain: [{ subject: 'CN=Leaf' }, { subject: 'CN=Root' }] };
  assert.match(formatReport(result, { lang: 'en', width: 120 }), /  1: Leaf\n  2: Root/);
  for (const lang of ['de', 'en']) {
    assert.ok(formatReport(result, { lang, width: 20 }).split('\n').every(line => Array.from(line).length <= 20));
  }
});

test('report respects terminal widths for CJK, emoji and combining characters', () => {
  const value = '例子🔒e\u0301'.repeat(25);
  const result = { domain: 'example.com', connection: { address: value, protocol: 'TLSv1.3' } };
  for (const width of [20, 40, 80, 120]) {
    for (const color of [false, true]) {
      const report = formatReport(result, { lang: 'en', width, color });
      assert.ok(report.split('\n').every(line => stringWidth(line) <= width));
      const plain = report.replace(/\x1b\[[\d;]+m/g, '').replace(/\s/g, '');
      assert.equal((plain.match(/例子/g) || []).length, 25);
      assert.equal((plain.match(/🔒/g) || []).length, 25);
      assert.equal((plain.normalize('NFC').match(/é/g) || []).length, 25);
    }
  }
});

test('CLI highlights validity end in yellow within 14 days and red after expiry', () => {
  const now = Date.parse('2026-01-01T12:00:00Z');
  const base = { domain: 'example.com', checkedAt: new Date(now).toISOString(),
    connection: { authorized: true, hostnameMatches: true }, validity: { validNow: true } };
  for (const lang of ['de', 'en']) {
    const label = lang === 'de' ? 'Gültig bis:' : 'Valid until:';
    for (const [days, issues, expected] of [[15, [], null], [14.01, [], null], [14, [], '33;1'],
      [1, [], '33;1'], [0, [], '33;1'], [-0.1, [], '31;1'], [5, ['EXPIRED'], '31;1']]) {
      const result = { ...base, certificates: [{ subject: 'CN=example.com', validFrom: '2025-01-01',
        validTo: new Date(now + days * 86400000).toISOString(), issues }] };
      const report = formatReport(result, { lang, color: true });
      const line = report.split('\n').find(value => value.includes(label));
      if (expected) assert.ok(line.startsWith(`\x1b[${expected}m  ${label}`));
      else assert.ok(!line.includes('\x1b'));
      assert.equal(report.replace(/\x1b\[[\d;]+m/g, ''), formatReport(result, { lang }));
      if (expected === '33;1') assert.match(report.split('\n')[1], /Certificate checks passed|Zertifikatsprüfung bestanden/);
    }
  }
});

test('all certificates share the same value column despite different optional fields', () => {
  const certificate = { subject: 'CN=example.com', subjectAltName: 'DNS:example.com', serialNumber: '0123',
    validFrom: '2025-01-01', validTo: '2030-01-01', source: 'server' };
  const result = { domain: 'example.com', certificates: [certificate,
    { ...certificate, subject: 'CN=Intermediate', intermediate: true },
    { ...certificate, subject: 'CN=Root', ca: true, selfSigned: true, inTrustStore: true }] };
  for (const lang of ['de', 'en']) for (const verbose of [false, true]) {
    const report = formatReport(result, { lang, verbose });
    const sans = report.split('\n').filter(line => line.startsWith('  SAN:'));
    const serials = report.split('\n').filter(line => line.includes(lang === 'de' ? 'Seriennummer:' : 'Serial number:'));
    assert.equal(sans.length, 3);
    assert.equal(new Set(sans.map(line => line.indexOf('DNS:example.com'))).size, 1);
    for (const line of serials) assert.equal(line.indexOf('0123'), sans[0].indexOf('DNS:example.com'));
    const trust = report.split('\n').find(line => line.startsWith('  Truststore:'));
    assert.equal(trust.indexOf(lang === 'de' ? 'Enthalten' : 'Present'), sans[0].indexOf('DNS:example.com'));
  }
});
