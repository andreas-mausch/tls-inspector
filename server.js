import http from 'node:http';
import { X509Certificate } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { normalizeTarget, classifyPolicies, InspectionError } from './lib.js';
import { resolvePublicAddresses, connectTls } from './network.js';
import { assessCertificates } from './certificate-assessment.js';
import { completeChain } from './chain-completion.js';
import { locales } from './public/i18n.js';

const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || '127.0.0.1';
let active = 0;
const rates = new Map();

function opensslText(pem) {
  return new Promise((resolve, reject) => {
    const child = spawn('openssl', ['x509', '-noout', '-text'], { stdio: ['pipe', 'pipe', 'pipe'] });
    let output = '';
    const timer = setTimeout(() => child.kill(), 3000);
    child.stdout.on('data', chunk => { output += chunk; });
    child.stderr.resume();
    child.stdin.on('error', () => {});
    child.on('error', () => { clearTimeout(timer); reject(new InspectionError('CERTIFICATE_PARSE')); });
    child.on('close', code => { clearTimeout(timer); code === 0 ? resolve(output) : reject(new InspectionError('CERTIFICATE_PARSE')); });
    child.stdin.end(pem);
  });
}

async function inspect({ domain, port }) {
  const addresses = await resolvePublicAddresses(domain);
  let result;
  try { result = await connectTls(domain, addresses, { port }); }
  catch (error) {
    if (error.connection) error.partial = { domain, checkedAt: new Date().toISOString(), connection: error.connection, certificates: [] };
    throw error;
  }
  if (!result.chain.length) throw new InspectionError('NO_CERTIFICATE');
  const now = Date.now();
  const completed = completeChain(result.chain.map(raw => new X509Certificate(raw)));
  const parsed = completed.certificates;
  const assessment = assessCertificates(parsed, result.connection, now, completed.links);
  const certificates = await Promise.all(parsed.map(async (cert, index) => {
    const pem = cert.toString();
    const text = await opensslText(pem);
    const key = cert.publicKey;
    return { subject: cert.subject, issuer: cert.issuer, serialNumber: cert.serialNumber, validFrom: cert.validFrom, validTo: cert.validTo, fingerprint: cert.fingerprint, fingerprint256: cert.fingerprint256, fingerprint512: cert.fingerprint512, subjectAltName: cert.subjectAltName || null, keyUsage: cert.keyUsage || [], ca: cert.ca, publicKey: { type: key.asymmetricKeyType, details: key.asymmetricKeyDetails }, signatureAlgorithm: text.match(/Signature Algorithm:\s*([^\n]+)/)?.[1]?.trim() || null, validation: classifyPolicies(text), ...assessment.certificates[index], pem, text };
  }));
  for (const cert of certificates) {
    cert.source = completed.sources[certificates.indexOf(cert)];
    cert.chainLink = completed.links[certificates.indexOf(cert)];
    cert.inTrustStore = completed.inTrustStore[certificates.indexOf(cert)];
    cert.publicKey.details = JSON.parse(JSON.stringify(cert.publicKey.details || {}, (_, value) => typeof value === 'bigint' ? value.toString() : value));
    if (cert.ca) cert.validation = { ...cert.validation, type: 'NA', evidence: null };
  }
  const leaf = certificates[0];
  return { domain, checkedAt: new Date(now).toISOString(), connection: result.connection, certificates, diagnostics: { authorization: assessment.authorization }, validity: { validNow: now >= Date.parse(leaf.validFrom) && now <= Date.parse(leaf.validTo), daysRemaining: Math.ceil((Date.parse(leaf.validTo) - now) / 86400000) }, limitations: ['limitRevocation', 'limitHandshake', 'limitTrust', 'limitNetwork'] };
}

const assets = { '/': ['index.html', 'text/html; charset=utf-8'], '/style.css': ['style.css', 'text/css; charset=utf-8'], '/app.js': ['app.js', 'text/javascript; charset=utf-8'] };
assets['/favicon.svg'] = ['favicon.svg', 'image/svg+xml'];
assets['/input.js'] = ['input.js', 'text/javascript; charset=utf-8'];
assets['/export.js'] = ['export.js', 'text/javascript; charset=utf-8'];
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
