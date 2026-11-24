import test from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import net from 'node:net';
import { once } from 'node:events';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { resolvePublicAddresses, connectTls, tlsConnectionError } from '../network.js';
import { InspectionError } from '../lib.js';
import { X509Certificate } from 'node:crypto';
import { assessCertificates } from '../certificate-assessment.js';

const missing = () => Promise.reject(Object.assign(new Error('No records'), { code: 'ENODATA' }));
test('failed TLS retains the connected endpoint without inventing negotiated data', async () => {
  const server = net.createServer(socket => socket.once('data', () => socket.destroy()));
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    await assert.rejects(connectTls('example.com', [{ address: '127.0.0.1', family: 4 }], { port: server.address().port }), error => {
      assert.equal(error.connection.address, '127.0.0.1');
      assert.equal(error.connection.handshakeComplete, false);
      assert.equal(error.connection.protocol, null);
      assert.equal(error.connection.cipher, null);
      return true;
    });
  } finally { server.close(); await once(server, 'close'); }
});
test('resolves IPv4-only, IPv6-only and dual-stack domains', async () => {
  assert.deepEqual(await resolvePublicAddresses('example.com', { lookup4: async () => ['1.1.1.1'], lookup6: missing }), [{ address: '1.1.1.1', family: 4 }]);
  assert.deepEqual(await resolvePublicAddresses('example.com', { lookup4: missing, lookup6: async () => ['2606:4700:4700::1111'] }), [{ address: '2606:4700:4700::1111', family: 6 }]);
  assert.deepEqual(await resolvePublicAddresses('example.com', { lookup4: async () => ['1.1.1.1', '1.1.1.1'], lookup6: async () => ['2606:4700:4700::1111'] }), [{ address: '2606:4700:4700::1111', family: 6 }, { address: '1.1.1.1', family: 4 }]);
});
test('rejects mixed public/private results in either family', async () => {
  for (const [v4, v6] of [[['1.1.1.1'], ['::1']], [['192.168.1.1'], ['2606:4700:4700::1111']], [['1.1.1.1'], ['::ffff:127.0.0.1']]]) {
    await assert.rejects(resolvePublicAddresses('example.com', { lookup4: async () => v4, lookup6: async () => v6 }), { code: 'BLOCKED_TARGET' });
  }
});
test('handles failed DNS, deadlines and one usable family', async () => {
  await assert.rejects(resolvePublicAddresses('example.com', { lookup4: missing, lookup6: missing }), { code: 'DNS_FAILED' });
  const hanging = () => new Promise(() => {});
  await assert.rejects(resolvePublicAddresses('example.com', { lookup4: hanging, lookup6: missing, timeoutMs: 10 }), { code: 'DNS_TIMEOUT' });
  assert.deepEqual(await resolvePublicAddresses('example.com', { lookup4: async () => ['1.1.1.1'], lookup6: hanging, timeoutMs: 10 }), [{ address: '1.1.1.1', family: 4 }]);
});

test('maps network failures without confusing them with certificate validation', () => {
  assert.equal(tlsConnectionError({ code: 'ERR_SSL_DH_KEY_TOO_SMALL' }).code, 'TLS_DH_TOO_SMALL');
  assert.equal(tlsConnectionError({ code: 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION' }).code, 'TLS_VERSION_UNSUPPORTED');
  assert.equal(tlsConnectionError({ code: 'ECONNRESET' }).code, 'TLS_CONNECTION_RESET');
  assert.equal(tlsConnectionError({ code: 'ECONNREFUSED' }).code, 'TLS_CONNECTION_REFUSED');
  assert.equal(tlsConnectionError({ errors: [{ code: 'ENETUNREACH' }, { code: 'ECONNREFUSED' }] }).code, 'TLS_UNREACHABLE');
  assert.equal(tlsConnectionError({ code: 'ERR_SSL_WRONG_VERSION_NUMBER' }).code, 'TLS_HANDSHAKE_FAILED');
  const timeout = new InspectionError('TLS_TIMEOUT');
  assert.equal(tlsConnectionError(timeout), timeout);
});

test('pinned TLS connections preserve SNI, show expired certificates and fall back between families', async t => {
  const directory = await mkdtemp('/tmp/opencode/tls-network-test-');
  t.after(() => rm(directory, { recursive: true, force: true }));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '1', '-subj', '/CN=example.com', '-keyout', `${directory}/key.pem`, '-out', `${directory}/cert.pem`], { stdio: 'ignore' });
  const options = { key: await readFile(`${directory}/key.pem`), cert: await readFile(`${directory}/cert.pem`) };
  const createServer = async (host, credentials = options) => {
    const server = tls.createServer(credentials, socket => { assert.equal(socket.servername, 'example.com'); socket.end(); });
    server.listen(0, host); await once(server, 'listening');
    t.after(() => new Promise(resolve => server.close(resolve)));
    return server.address().port;
  };
  const port4 = await createServer('127.0.0.1');
  const result4 = await connectTls('example.com', [{ address: '::1', family: 6 }, { address: '127.0.0.1', family: 4 }], { port: port4 });
  assert.equal(result4.connection.family, 'IPv4');
  assert.equal(result4.connection.address, '127.0.0.1');
  assert.equal(result4.connection.hostnameMatches, true);
  assert.equal(result4.chain.length, 1);
  assert.equal(result4.connection.authorized, false, 'Self-signed test certificate is not trusted');
  // OpenSSL ca supports explicit validity dates across OpenSSL versions.
  await writeFile(`${directory}/index.txt`, '');
  await writeFile(`${directory}/serial`, '01\n');
  await writeFile(`${directory}/ca.cnf`, `[ca]\ndefault_ca=test\n[test]\ndatabase=${directory}/index.txt\nserial=${directory}/serial\nnew_certs_dir=${directory}\nprivate_key=${directory}/key.pem\ndefault_md=sha256\npolicy=policy\n[policy]\ncommonName=supplied\n`);
  execFileSync('openssl', ['req', '-new', '-key', `${directory}/key.pem`, '-subj', '/CN=example.com', '-out', `${directory}/request.pem`], { stdio: 'ignore' });
  execFileSync('openssl', ['ca', '-selfsign', '-batch', '-config', `${directory}/ca.cnf`, '-in', `${directory}/request.pem`, '-out', `${directory}/expired.pem`, '-startdate', '20000101000000Z', '-enddate', '20000102000000Z'], { stdio: 'ignore' });
  const portExpired = await createServer('127.0.0.1', { ...options, cert: await readFile(`${directory}/expired.pem`) });
  const expired = await connectTls('example.com', [{ address: '127.0.0.1', family: 4 }], { port: portExpired });
  assert.ok(expired.chain.length, 'Expired certificates remain inspectable');
  assert.equal(expired.connection.authorized, false);
  assert.equal(expired.connection.authorizationError, 'CERT_HAS_EXPIRED');
  assert.equal(expired.connection.hostnameMatches, true);
  const assessment = assessCertificates(expired.chain.map(raw => new X509Certificate(raw)), expired.connection);
  assert.deepEqual(assessment.authorization.certificateIndexes, [0]);
  assert.ok(assessment.certificates[0].issues.includes('EXPIRED'));
  let port6;
  try { port6 = await createServer('::1'); }
  catch (error) { if (['EAFNOSUPPORT', 'EADDRNOTAVAIL'].includes(error.code)) { t.diagnostic('IPv6 loopback unavailable; IPv4 fallback tested'); return; } throw error; }
  const result6 = await connectTls('example.com', [{ address: '127.0.0.1', family: 4 }, { address: '::1', family: 6 }], { port: port6 });
  assert.equal(result6.connection.family, 'IPv6');
  assert.equal(result6.connection.address, '::1');
  assert.equal(result6.connection.hostnameMatches, true);
});
