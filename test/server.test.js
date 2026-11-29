import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';

test('serves locale modules and returns language-neutral API errors', async t => {
  const child = spawn(process.execPath, ['server.js'], { cwd: new URL('..', import.meta.url), env: { ...process.env, HOST: '127.0.0.1', PORT: '0' }, stdio: ['ignore', 'pipe', 'pipe'] });
  t.after(() => child.kill());
  // The actual bound port is printed after listening.
  const [chunk] = await once(child.stdout, 'data');
  const base = chunk.toString().match(/http:\/\/[^\s]+/)?.[0];
  assert.ok(base);
  for (const asset of ['/i18n.js', '/locales/de.js', '/locales/en.js', '/app.js', '/input.js']) {
    const response = await fetch(`${base}${asset}`);
    assert.equal(response.status, 200, asset);
    assert.match(response.headers.get('content-type'), /javascript/);
  }
  const response = await fetch(`${base}/api/check?domain=https://example.com`);
  assert.equal(response.status, 400);
  const data = await response.json();
  assert.deepEqual(data.error, { code: 'INVALID_DOMAIN' });
  assert.ok(Number.isFinite(data.durationMs) && data.durationMs >= 0);
  const favicon = await fetch(`${base}/favicon.svg`);
  assert.equal(favicon.status, 200);
  assert.equal(favicon.headers.get('content-type'), 'image/svg+xml');
  assert.match(await favicon.text(), /<svg/);
});

test('answers HEAD requests for static assets with the GET headers and no body', async t => {
  const child = spawn(process.execPath, ['server.js'], { cwd: new URL('..', import.meta.url), env: { ...process.env, HOST: '127.0.0.1', PORT: '0' }, stdio: ['ignore', 'pipe', 'pipe'] });
  t.after(() => child.kill());
  const [chunk] = await once(child.stdout, 'data');
  const base = chunk.toString().match(/http:\/\/[^\s]+/)?.[0];
  assert.ok(base);
  for (const asset of ['/', '/style.css']) {
    const head = await fetch(`${base}${asset}`, { method: 'HEAD' });
    assert.equal(head.status, 200, asset);
    const get = await fetch(`${base}${asset}`);
    assert.equal(head.headers.get('content-type'), get.headers.get('content-type'), asset);
    assert.equal(head.headers.get('content-security-policy'), get.headers.get('content-security-policy'), asset);
    assert.equal(head.headers.get('content-length'), String((await get.arrayBuffer()).byteLength), asset);
    assert.equal((await head.arrayBuffer()).byteLength, 0, asset);
  }
  const missing = await fetch(`${base}/nope.css`, { method: 'HEAD' });
  assert.equal(missing.status, 404);
});
