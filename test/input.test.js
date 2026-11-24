import test from 'node:test';
import assert from 'node:assert/strict';
import { domainFromPastedUrl } from '../public/input.js';

test('extracts domains from pasted URLs including IDN, paths and queries', () => {
  for (const value of ['https://www.bild.de', ' https://www.bild.de/ ', 'HTTPS://WWW.BILD.DE:443/news?x=1#top']) assert.equal(domainFromPastedUrl(value), 'www.bild.de');
  assert.equal(domainFromPastedUrl('http://example.com/path?q=https://other.example'), 'example.com');
  assert.equal(domainFromPastedUrl('https://bücher.de/katalog'), 'xn--bcher-kva.de');
  assert.equal(domainFromPastedUrl('https://example.com./'), 'example.com');
  assert.equal(domainFromPastedUrl('https://tls-v1-1.badssl.com:1011/'), 'tls-v1-1.badssl.com:1011');
  assert.equal(domainFromPastedUrl('http://example.com:80/path'), 'example.com:80');
});
test('leaves plain domains and invalid or unsupported URL pastes untouched', () => {
  for (const value of [undefined, '', 'example.com', 'text', 'ftp://example.com', 'https://user:secret@example.com',
    'https://example.com:65536', 'https://example.com:0', 'https://127.0.0.1', 'https://127.1', 'https://[::1]', 'https://localhost',
    'https://example.com\\evil', 'https://', 'https://exa mple.com', 'https://example.com\nhttps://other.example']) assert.equal(domainFromPastedUrl(value), null, String(value));
});
