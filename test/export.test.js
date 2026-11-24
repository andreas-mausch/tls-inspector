import test from 'node:test';
import assert from 'node:assert/strict';
import { serverChainPem } from '../public/export.js';

test('exports server certificates in order without local or unknown additions', () => {
  assert.equal(serverChainPem([{ source: 'server', pem: ' leaf\n' }, { source: 'server', pem: 'intermediate' }, { source: 'local', pem: 'root' }, { pem: 'unknown' }]), 'leaf\nintermediate\n');
  assert.equal(serverChainPem([]), '');
});
