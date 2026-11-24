import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeTarget } from '../lib.js';

test('normalizes domains with optional TLS ports', () => {
  assert.deepEqual(normalizeTarget('example.com'), { domain: 'example.com', port: 443 });
  assert.deepEqual(normalizeTarget(' TLS-V1-1.BADSSL.COM:1011 '), { domain: 'tls-v1-1.badssl.com', port: 1011 });
  for (const port of [1, 443, 65535]) assert.equal(normalizeTarget(`bücher.de:${port}`).port, port);
});
test('rejects invalid ports, URLs, IPs and credentials', () => {
  for (const port of ['', '0', '65536', '-1', '1.5', 'abc', '443/path', '443:80']) {
    assert.throws(() => normalizeTarget(`example.com:${port}`));
  }
  for (const input of ['https://example.com:443', '127.0.0.1:443', '[::1]:443', 'user@example.com:443']) {
    assert.throws(() => normalizeTarget(input));
  }
});
