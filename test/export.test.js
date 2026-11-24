import test from 'node:test';
import assert from 'node:assert/strict';
import { tlsChainPem } from '../public/export.js';

test('exports TLS-stack certificates in order without local or unknown additions', () => {
  assert.equal(tlsChainPem([{ source: 'tls', pem: ' leaf\n' }, { source: 'tls', pem: 'intermediate' }, { source: 'local', pem: 'root' }, { pem: 'unknown' }]), 'leaf\nintermediate\n');
  assert.equal(tlsChainPem([]), '');
});
