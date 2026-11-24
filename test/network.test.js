import test from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import { once } from 'node:events';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { resolvePublicAddresses, connectTls } from '../network.js';

const missing = () => Promise.reject(Object.assign(new Error('No records'), { code: 'ENODATA' }));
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

test('pinned TLS connections preserve SNI and fall back between families', async t => {
  const directory = await mkdtemp('/tmp/opencode/tls-network-test-');
  t.after(() => rm(directory, { recursive: true, force: true }));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '1', '-subj', '/CN=example.com', '-keyout', `${directory}/key.pem`, '-out', `${directory}/cert.pem`], { stdio: 'ignore' });
  const options = { key: await readFile(`${directory}/key.pem`), cert: await readFile(`${directory}/cert.pem`) };
  const createServer = async host => {
    const server = tls.createServer(options, socket => { assert.equal(socket.servername, 'example.com'); socket.end(); });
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
  let port6;
  try { port6 = await createServer('::1'); }
  catch (error) { if (['EAFNOSUPPORT', 'EADDRNOTAVAIL'].includes(error.code)) { t.diagnostic('IPv6 loopback unavailable; IPv4 fallback tested'); return; } throw error; }
  const result6 = await connectTls('example.com', [{ address: '127.0.0.1', family: 4 }, { address: '::1', family: 6 }], { port: port6 });
  assert.equal(result6.connection.family, 'IPv6');
  assert.equal(result6.connection.address, '::1');
  assert.equal(result6.connection.hostnameMatches, true);
});
