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

test('answers HEAD requests with the GET headers and no body', async t => {
  const child = spawn(process.execPath, ['server.js'], { cwd: new URL('..', import.meta.url), env: { ...process.env, HOST: '127.0.0.1', PORT: '0' }, stdio: ['ignore', 'pipe', 'pipe'] });
  t.after(() => child.kill());
  const [chunk] = await once(child.stdout, 'data');
  const base = chunk.toString().match(/http:\/\/[^\s]+/)?.[0];
  assert.ok(base);
  for (const path of ['/', '/style.css']) {
    const head = await fetch(`${base}${path}`, { method: 'HEAD' });
    assert.equal(head.status, 200, path);
    const get = await fetch(`${base}${path}`);
    assert.equal(head.headers.get('content-type'), get.headers.get('content-type'), path);
    assert.equal(head.headers.get('content-security-policy'), get.headers.get('content-security-policy'), path);
    assert.equal(head.headers.get('content-length'), String((await get.arrayBuffer()).byteLength), path);
    assert.equal((await head.arrayBuffer()).byteLength, 0, path);
  }
  // Exact byte parity cannot be asserted on the API: each live inspection
  // embeds a varying floating-point durationMs. Assert the contract instead.
  const head = await fetch(`${base}/api/check?domain=https://example.com`, { method: 'HEAD' });
  assert.equal(head.status, 400);
  assert.equal(head.headers.get('cache-control'), 'no-store');
  assert.match(head.headers.get('content-type'), /application\/json/);
  assert.ok(Number(head.headers.get('content-length')) > 0);
  assert.equal((await head.arrayBuffer()).byteLength, 0);
  const missing = await fetch(`${base}/nope.css`, { method: 'HEAD' });
  assert.equal(missing.status, 404);
});

test('rejects unsupported methods on known routes with 405 and Allow', async t => {
  const child = spawn(process.execPath, ['server.js'], { cwd: new URL('..', import.meta.url), env: { ...process.env, HOST: '127.0.0.1', PORT: '0' }, stdio: ['ignore', 'pipe', 'pipe'] });
  t.after(() => child.kill());
  const [chunk] = await once(child.stdout, 'data');
  const base = chunk.toString().match(/http:\/\/[^\s]+/)?.[0];
  assert.ok(base);
  for (const path of ['/api/check?domain=example.com', '/style.css']) {
    const post = await fetch(`${base}${path}`, { method: 'POST' });
    assert.equal(post.status, 405, path);
    assert.equal(post.headers.get('allow'), 'GET, HEAD', path);
  }
  // Unknown paths stay 404 for any method, without leaking which routes exist.
  const unknown = await fetch(`${base}/nope.css`, { method: 'POST' });
  assert.equal(unknown.status, 404);
});
