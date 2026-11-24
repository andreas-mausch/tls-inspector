import test from 'node:test';
import assert from 'node:assert/strict';
import { keyExchangeProperties, keyExchangeDescription } from '../public/key-exchange.js';

test('selects brief descriptions for hybrid, curve, DH and unknown mechanisms', () => {
  assert.equal(keyExchangeDescription({ name: 'X25519MLKEM768' }), 'exchangeBriefHybrid');
  assert.equal(keyExchangeDescription({ name: 'X25519' }), 'exchangeBriefCurve');
  assert.equal(keyExchangeDescription({ type: 'DH' }), 'exchangeBriefDH');
  assert.equal(keyExchangeDescription({ name: 'X25519Kyber768Draft00' }), 'exchangeBriefDraft');
  assert.equal(keyExchangeDescription(null), 'exchangeBriefGeneric');
});

test('recognized ML-KEM hybrids have post-quantum protection', () => {
  for (const name of ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024']) {
    assert.deepEqual(keyExchangeProperties({ name, type: 'ECDH' }), { postQuantum: 'yes', hybrid: 'yes' });
  }
});
test('classical groups do not receive post-quantum protection', () => {
  for (const name of ['X25519', 'X448', 'prime256v1', 'secp256r1', 'P-256', 'secp384r1', 'P-384', 'secp521r1', 'P-521']) {
    assert.deepEqual(keyExchangeProperties({ name }), { postQuantum: 'no', hybrid: 'no' });
  }
  assert.deepEqual(keyExchangeProperties({ type: 'DH' }), { postQuantum: 'no', hybrid: 'no' });
});
test('draft and unknown groups are not given an unsupported positive verdict', () => {
  assert.deepEqual(keyExchangeProperties({ name: 'X25519Kyber768Draft00', type: 'ECDH' }), { postQuantum: 'unknown', hybrid: 'yes' });
  assert.deepEqual(keyExchangeProperties({ name: 'unknown' }), { postQuantum: 'unknown', hybrid: 'unknown' });
  assert.deepEqual(keyExchangeProperties(null), { postQuantum: 'unknown', hybrid: 'unknown' });
});
