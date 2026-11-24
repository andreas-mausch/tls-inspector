import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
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
  assert.match(report, /SAN: DNS:\*\.badssl.com, DNS:badssl.com/);
  assert.match(report, /Seriennummer: 0123ABCD/);
  assert.match(formatReport(result, { lang: 'en' }), /Serial number: 0123ABCD/);
  assert.match(report, /\x1b\[31;1m  Befunde: HOSTNAME_MISMATCH, EXPIRED/);
  assert.match(report, /\x1b\[31;1m  Gültig bis:/);
  assert.ok(report.indexOf('Verbindung') > report.indexOf('Zertifikatskette'));
  assert.ok(!formatReport(result).includes('\x1b'));
});

test('CLI validity dates include localized relative distances', () => {
  const result = { domain: 'example.com', checkedAt: '2026-01-15T12:00:00Z',
    certificates: [{ subject: 'CN=example.com', validFrom: '2024-01-15T12:00:00Z', validTo: '2028-01-15T12:00:00Z' }] };
  const german = formatReport(result);
  assert.match(german, /Gültig von:.*\(vor 2 Jahren\)/);
  assert.match(german, /Gültig bis:.*\(in 2 Jahren\)/);
  const english = formatReport(result, { lang: 'en' });
  assert.match(english, /Valid from:.*\(2 years ago\)/);
  assert.match(english, /Valid until:.*\(in 2 years\)/);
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
  assert.match(success, /OpenSSL-Kettenprüfung: OK/);
  assert.doesNotMatch(success, /Tiefe 0|OpenSSL: 0/);
  assert.match(formatReport(result, { lang: 'en' }), /OpenSSL chain verification: OK/);
  result.connection.verification = { code: 10, message: 'certificate has expired', depth: 1 };
  assert.match(formatReport(result, { color: true }), /\x1b\[31;1m  OpenSSL-Kettenprüfung: 10 · certificate has expired · Tiefe 1/);
  assert.match(formatReport(result, { lang: 'en' }), /OpenSSL chain verification: 10 · certificate has expired · depth 1/);
});

test('partial handshake failure reports highlight the verdict and error in red', () => {
  const partial = { domain: 'dh480.badssl.com', connection: {
    handshakeComplete: false, errorCode: 'TLS_DH_TOO_SMALL', port: 443
  }, certificates: [] };
  const report = formatReport(partial, { color: true });
  assert.match(report.split('\n')[1], /\x1b\[31;1m! Zertifikatsprüfung nicht bestanden · TLS_DH_TOO_SMALL\x1b\[0m/);
  assert.match(report, /\x1b\[31;1m  Fehler: TLS_DH_TOO_SMALL\x1b\[0m/);
  assert.ok(!formatReport(partial, { color: false }).includes('\x1b'));
});
