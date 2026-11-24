import test from 'node:test';
import assert from 'node:assert/strict';
import { outsideValidatedPath } from '../public/validation-path.js';

test('compares exact fingerprints, not names, only against a successful path', () => {
  const sent = { subject: 'Same CA', source: 'server', fingerprint256: 'cross-signed' };
  const result = { connection: { authorized: true }, validatedChain: [{ subject: 'Same CA', fingerprint256: 'self-signed' }] };
  assert.equal(outsideValidatedPath(sent, result), true);
  assert.equal(outsideValidatedPath({ ...sent, fingerprint256: 'self-signed' }, result), false);
  assert.equal(outsideValidatedPath({ ...sent, source: 'local' }, result), false);
  assert.equal(outsideValidatedPath(sent, { ...result, connection: { authorized: false } }), false);
  assert.equal(outsideValidatedPath(sent, { ...result, validatedChain: [] }), false);
  assert.equal(outsideValidatedPath(sent, { ...result, validatedChain: [{}] }), false);
  assert.equal(outsideValidatedPath(sent, {}), false);
});
