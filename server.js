import http from 'node:http';
import tls from 'node:tls';
import { X509Certificate } from 'node:crypto';
import { resolve4 } from 'node:dns/promises';
import { readFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { normalizeDomain, isPublicIPv4, classifyPolicies } from './lib.js';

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
    child.on('error', error => { clearTimeout(timer); reject(error); });
    child.on('close', code => { clearTimeout(timer); code === 0 ? resolve(output) : reject(new Error('OpenSSL konnte das Zertifikat nicht lesen.')); });
    child.stdin.end(pem);
  });
}

function connect(domain, address) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host: address, port: 443, servername: domain, rejectUnauthorized: false, minVersion: 'TLSv1.2', ALPNProtocols: ['h2', 'http/1.1'] });
    const timer = setTimeout(() => socket.destroy(new Error('Zeitüberschreitung beim TLS-Verbindungsaufbau.')), 8000);
    socket.once('error', error => { clearTimeout(timer); reject(error); });
    socket.once('secureConnect', () => {
      try {
        const peer = socket.getPeerCertificate(true);
        const hostnameError = tls.checkServerIdentity(domain, peer);
        const chain = [];
        const seen = new Set();
        let current = peer;
        while (current?.raw && !seen.has(current.fingerprint256) && chain.length < 12) {
          seen.add(current.fingerprint256);
          chain.push(current.raw);
          current = current.issuerCertificate;
        }
        resolve({ chain, connection: { address, port: 443, protocol: socket.getProtocol(), cipher: socket.getCipher(), alpn: socket.alpnProtocol || 'Nicht ausgehandelt', ephemeralKey: socket.getEphemeralKeyInfo(), authorized: socket.authorized, authorizationError: socket.authorizationError ? String(socket.authorizationError) : null, hostnameMatches: !hostnameError, hostnameError: hostnameError?.message || null } });
      } catch (error) { reject(error); }
      finally { clearTimeout(timer); socket.destroy(); }
    });
  });
}

async function inspect(domain) {
  const addresses = await Promise.race([resolve4(domain), new Promise((_, reject) => { const timer = setTimeout(() => reject(new Error('DNS-Zeitüberschreitung.')), 4000); timer.unref(); })]);
  if (!addresses.length || addresses.some(address => !isPublicIPv4(address))) throw new Error('Diese Domain hat keine ausschließlich öffentlichen IPv4-Adressen. Interne Ziele sind gesperrt.');
  const result = await connect(domain, addresses[0]);
  if (!result.chain.length) throw new Error('Der Server hat kein Zertifikat geliefert.');
  const certificates = await Promise.all(result.chain.map(async raw => {
    const cert = new X509Certificate(raw);
    const pem = cert.toString();
    const text = await opensslText(pem);
    const key = cert.publicKey;
    return { subject: cert.subject, issuer: cert.issuer, serialNumber: cert.serialNumber, validFrom: cert.validFrom, validTo: cert.validTo, fingerprint: cert.fingerprint, fingerprint256: cert.fingerprint256, fingerprint512: cert.fingerprint512, subjectAltName: cert.subjectAltName || 'Keine', keyUsage: cert.keyUsage || [], ca: cert.ca, publicKey: { type: key.asymmetricKeyType, details: key.asymmetricKeyDetails }, signatureAlgorithm: text.match(/Signature Algorithm:\s*([^\n]+)/)?.[1]?.trim() || 'Unbekannt', validation: classifyPolicies(text), pem, text };
  }));
  for (const cert of certificates) {
    cert.publicKey.details = JSON.parse(JSON.stringify(cert.publicKey.details || {}, (_, value) => typeof value === 'bigint' ? value.toString() : value));
    if (cert.ca) cert.validation = { ...cert.validation, type: 'Nicht anwendbar', description: 'CA-Zertifikat: Die Policy-OIDs beschreiben zugelassene Ausstellungsrichtlinien, keinen DV-/OV-/EV-Typ dieser Domain.', evidence: null };
  }
  const leaf = certificates[0];
  const now = Date.now();
  return { domain, checkedAt: new Date().toISOString(), connection: result.connection, certificates, validity: { validNow: now >= Date.parse(leaf.validFrom) && now <= Date.parse(leaf.validTo), daysRemaining: Math.ceil((Date.parse(leaf.validTo) - now) / 86400000) }, limitations: ['Keine OCSP-/CRL-Sperrprüfung oder Certificate-Transparency-Prüfung.', 'Ein einzelner TLS-Handshake, kein vollständiger Cipher-/Protokoll-Sicherheitsscan.', 'Vertrauen gemäß lokalem Node.js-Truststore; Browser können anders urteilen.', 'Nur IPv4 und Port 443; angezeigte Kette kann um lokal ergänzte Zertifikate erweitert sein.'] };
}

const assets = { '/': ['index.html', 'text/html; charset=utf-8'], '/style.css': ['style.css', 'text/css; charset=utf-8'], '/app.js': ['app.js', 'text/javascript; charset=utf-8'] };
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
    if (active >= 8 || rate.count > 20) { res.writeHead(429); res.end(JSON.stringify({ error: 'Zu viele Prüfungen. Bitte in einer Minute erneut versuchen.' })); return; }
    active++;
    try { res.end(JSON.stringify(await inspect(normalizeDomain(url.searchParams.get('domain'))))); }
    catch (error) { res.writeHead(400); res.end(JSON.stringify({ error: error.message })); }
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
server.listen(port, host, () => console.log(`TLS-Zertifikatprüfung: http://${host}:${port}`));
