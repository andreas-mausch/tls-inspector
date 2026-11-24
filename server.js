import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { normalizeTarget, InspectionError } from './lib.js';
import { inspect } from './inspection.js';
import { locales } from './public/i18n.js';

const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || '127.0.0.1';
let active = 0;
const rates = new Map();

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
  if (req.method === 'GET' && url.pathname === '/api/check') {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    const ip = req.socket.remoteAddress;
    const now = Date.now();
    for (const [key, value] of rates) if (now - value.start > 60000) rates.delete(key);
    const rate = rates.get(ip) || { start: now, count: 0 };
    rate.count++;
    rates.set(ip, rate);
    if (active >= 8 || rate.count > 20) { res.writeHead(429); res.end(JSON.stringify({ error: { code: 'RATE_LIMITED' } })); return; }
    active++;
    const started = performance.now();
    try {
      const result = await inspect(normalizeTarget(url.searchParams.get('domain')));
      res.end(JSON.stringify({ ...result, durationMs: performance.now() - started }));
    }
    catch (error) { res.writeHead(400); res.end(JSON.stringify({ error: { code: error instanceof InspectionError ? error.code : 'CHECK_FAILED' }, durationMs: performance.now() - started, ...(error.partial ? { partial: error.partial } : {}) })); }
    finally { active--; }
    return;
  }
  if (req.method === 'GET' && assets[url.pathname]) {
    const [file, contentType] = assets[url.pathname];
    try { const content = await readFile(new URL(`./public/${file}`, import.meta.url)); res.setHeader('Content-Type', contentType); res.end(content); }
    catch { res.writeHead(500); res.end('Datei nicht verfügbar.'); }
    return;
  }
  res.writeHead(404); res.end('Nicht gefunden');
});
server.listen(port, host, () => console.log(`TLS Inspector: http://${host}:${server.address().port}`));
