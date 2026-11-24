import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { native, certificateMetadata } from '../openssl.js';
import { connectTls } from '../network.js';
import { testCertificate } from './certificates.js';
import { createTlsTestServer } from './tls-server.js';

test('reads EC signature algorithm and policy OIDs directly from libcrypto', () => {
  const metadata = certificateMetadata(testCertificate({ policies: true }).cert);
  assert.equal(metadata.signatureAlgorithm, 'ecdsa-with-SHA256');
  assert.deepEqual(metadata.policies, ['2.23.140.1.2.1']);
  assert.throws(() => certificateMetadata('not a certificate'));
});

test('captures the same handshake server chain and only exposes a successfully validated path', async t => {
  const credentials = testCertificate();
  const store = native.X509_STORE_new();
  const buffer = Buffer.from(credentials.cert);
  const bio = native.BIO_new_mem_buf(buffer, buffer.length);
  const cert = native.PEM_read_bio_X509(bio, null, null, null);
  assert.equal(native.X509_STORE_add_cert(store, cert), 1);
  native.X509_free(cert); native.BIO_free(bio);
  t.after(() => native.X509_STORE_free(store));
  const server = createTlsTestServer(credentials, socket => socket.end());
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const addresses = [{ address: '127.0.0.1', family: 4 }], port = server.address().port;
  const result = await connectTls('example.com', addresses, { port, store });
  assert.equal(result.connection.authorized, true);
  assert.equal(result.connection.hostnameMatches, true);
  assert.equal(result.connection.verification.code, 0);
  assert.deepEqual(result.chain, [credentials.cert]);
  assert.deepEqual(result.serverChain.certificates, result.chain);
  assert.deepEqual(result.validatedChain, result.chain);
  const mismatch = await connectTls('wrong.example.com', addresses, { port, store });
  assert.equal(mismatch.connection.authorized, true, 'Chain trust is separate from hostname validation');
  assert.equal(mismatch.connection.hostnameMatches, false);
  const untrusted = await connectTls('example.com', addresses, { port });
  assert.equal(untrusted.connection.authorized, false);
  assert.deepEqual(untrusted.validatedChain, []);
});

test('runtime contains no node:tls imports, child processes or certificate-output parsing', async () => {
  for (const path of ['server.js', 'network.js', 'openssl.js', 'chain-completion.js', 'lib.js']) {
    const source = await readFile(new URL(`../${path}`, import.meta.url), 'utf8');
    assert.ok(!source.includes("from 'node:tls'"), path);
    assert.ok(!source.includes('node:child_process'), path);
    assert.ok(!source.includes('.match(') && !source.includes('.matchAll('), path);
  }
});
