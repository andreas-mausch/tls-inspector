import test from 'node:test';
import assert from 'node:assert/strict';
import { createTlsTestServer } from './tls-server.js';
import net from 'node:net';
import { once } from 'node:events';
import { testCertificate } from './certificates.js';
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
  assert.equal(tlsConnectionError({ code: 'ECONNRESET' }).code, 'TLS_CONNECTION_RESET');
  assert.equal(tlsConnectionError({ code: 'ECONNREFUSED' }).code, 'TLS_CONNECTION_REFUSED');
  assert.equal(tlsConnectionError({ errors: [{ code: 'ENETUNREACH' }, { code: 'ECONNREFUSED' }] }).code, 'TLS_UNREACHABLE');
  assert.equal(tlsConnectionError({ code: 'UNKNOWN' }).code, 'TLS_HANDSHAKE_FAILED');
  const timeout = new InspectionError('TLS_TIMEOUT');
  assert.equal(tlsConnectionError(timeout), timeout);
});

test('pinned TLS connections preserve SNI, show expired certificates and fall back between families', async t => {
  const options = testCertificate();
  const createServer = async (host, credentials = options) => {
    const server = createTlsTestServer(credentials, socket => { assert.equal(socket.servername, 'example.com'); socket.end(); });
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
  const portExpired = await createServer('127.0.0.1', testCertificate({ expired: true }));
  const expired = await connectTls('example.com', [{ address: '127.0.0.1', family: 4 }], { port: portExpired });
  assert.ok(expired.chain.length, 'Expired certificates remain inspectable');
  assert.equal(expired.connection.authorized, false);
  assert.equal(expired.connection.authorizationError, 'DEPTH_ZERO_SELF_SIGNED_CERT', 'OpenSSL reports the trust failure first');
  assert.deepEqual(expired.validatedChain, [], 'An unsuccessful path build must not be called validated');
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
