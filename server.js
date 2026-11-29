import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { normalizeTarget, InspectionError } from './lib.js';
import { inspect } from './inspection.js';
import { locales } from './public/i18n.js';

const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || '127.0.0.1';
// Rate limiting is enforced by the reverse proxy (see deploy/Caddyfile).

const assets = { '/': ['index.html', 'text/html; charset=utf-8'], '/style.css': ['style.css', 'text/css; charset=utf-8'], '/app.js': ['app.js', 'text/javascript; charset=utf-8'] };
assets['/favicon.svg'] = ['favicon.svg', 'image/svg+xml'];
assets['/input.js'] = ['input.js', 'text/javascript; charset=utf-8'];
assets['/export.js'] = ['export.js', 'text/javascript; charset=utf-8'];
assets['/validation-path.js'] = ['validation-path.js', 'text/javascript; charset=utf-8'];
assets['/dates.js'] = ['dates.js', 'text/javascript; charset=utf-8'];
assets['/key-exchange.js'] = ['key-exchange.js', 'text/javascript; charset=utf-8'];
assets['/cipher.js'] = ['cipher.js', 'text/javascript; charset=utf-8'];
assets['/i18n.js'] = ['i18n.js', 'text/javascript; charset=utf-8'];
for (const locale of Object.keys(locales)) assets[`/locales/${locale}.js`] = [`locales/${locale}.js`, 'text/javascript; charset=utf-8'];
const server = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  const url = new URL(req.url, 'http://localhost');
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    if (url.pathname === '/api/check' || assets[url.pathname]) { res.setHeader('Allow', 'GET, HEAD'); res.writeHead(405); res.end('Methode nicht erlaubt'); }
    else { res.writeHead(404); res.end('Nicht gefunden'); }
    return;
  }
  // Node suppresses the body of HEAD responses but sends no Content-Length
  // for them, so declare it explicitly; it must match the GET body.
  if (url.pathname === '/api/check') {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    const started = performance.now();
    try {
      const result = await inspect(normalizeTarget(url.searchParams.get('domain')));
      const body = JSON.stringify({ ...result, durationMs: performance.now() - started });
      res.setHeader('Content-Length', Buffer.byteLength(body)); res.end(body);
    }
    catch (error) { const body = JSON.stringify({ error: { code: error instanceof InspectionError ? error.code : 'CHECK_FAILED' }, durationMs: performance.now() - started, ...(error.partial ? { partial: error.partial } : {}) }); res.setHeader('Content-Length', Buffer.byteLength(body)); res.writeHead(400); res.end(body); }
    return;
  }
  if (assets[url.pathname]) {
    const [file, contentType] = assets[url.pathname];
    try { const content = await readFile(new URL(`./public/${file}`, import.meta.url)); res.setHeader('Content-Type', contentType); res.setHeader('Content-Length', content.length); res.end(content); }
    catch { res.writeHead(500); res.end('File unavailable.'); }
    return;
  }
  res.writeHead(404); res.end('Nicht gefunden');
});
server.listen(port, host, () => console.log(`TLS Inspector: http://${host}:${server.address().port}`));
