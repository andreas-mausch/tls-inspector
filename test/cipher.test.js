import test from 'node:test';
import assert from 'node:assert/strict';
import { cipherProperties } from '../public/cipher.js';

test('recognizes common AEAD cipher suites and key lengths', () => {
  for (const name of ['TLS_AES_256_GCM_SHA384', 'ECDHE-RSA-AES256-GCM-SHA384']) {
    assert.deepEqual(cipherProperties({ name }), { description: 'cipherBriefGCM', bits: 256, aead: true, legacy: false });
  }
  assert.equal(cipherProperties({ name: 'TLS_AES_128_CCM_SHA256' }).bits, 128);
  assert.equal(cipherProperties({ name: 'TLS_CHACHA20_POLY1305_SHA256' }).aead, true);
});
test('marks older suites without guessing unknown mechanisms', () => {
  for (const name of ['TLS_RSA_WITH_AES_128_CBC_SHA', 'AES256-SHA', 'RC4-SHA', 'DES-CBC3-SHA']) {
    assert.equal(cipherProperties({ name }).legacy, true);
  }
  assert.deepEqual(cipherProperties({ name: 'unknown' }), { description: 'cipherBriefUnknown' });
});
