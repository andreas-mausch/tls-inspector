import { resolve4, resolve6 } from 'node:dns/promises';
import tls from 'node:tls';
import { isIP } from 'node:net';
import { InspectionError, isPublicAddress } from './lib.js';

export function tlsConnectionError(error) {
  if (error instanceof InspectionError) return error;
  const codes = [error?.code, ...(error?.errors || []).map(item => item.code)];
  if (codes.includes('ERR_SSL_DH_KEY_TOO_SMALL')) return new InspectionError('TLS_DH_TOO_SMALL');
  if (codes.some(code => ['ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION', 'ERR_SSL_UNSUPPORTED_PROTOCOL', 'ERR_SSL_VERSION_TOO_LOW'].includes(code))) return new InspectionError('TLS_VERSION_UNSUPPORTED');
  if (codes.includes('ECONNRESET')) return new InspectionError('TLS_CONNECTION_RESET');
  if (codes.some(code => ['ENETUNREACH', 'EHOSTUNREACH', 'EADDRNOTAVAIL'].includes(code))) return new InspectionError('TLS_UNREACHABLE');
  if (codes.includes('ECONNREFUSED')) return new InspectionError('TLS_CONNECTION_REFUSED');
  return new InspectionError('TLS_HANDSHAKE_FAILED');
}

async function withDeadline(operation, timeoutMs) {
  let timer;
  try {
    return await Promise.race([
      Promise.resolve().then(operation),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new InspectionError('DNS_TIMEOUT')), timeoutMs); })
    ]);
  } finally { clearTimeout(timer); }
}

export async function resolvePublicAddresses(domain, { lookup4 = resolve4, lookup6 = resolve6, timeoutMs = 4000 } = {}) {
  const results = await Promise.allSettled([
    withDeadline(() => lookup6(domain), timeoutMs),
    withDeadline(() => lookup4(domain), timeoutMs)
  ]);
  const addresses = [...new Set(results.flatMap(result => result.status === 'fulfilled' ? result.value : []))];
  if (!addresses.length) {
    throw new InspectionError(results.some(result => result.status === 'rejected' && result.reason.code === 'DNS_TIMEOUT') ? 'DNS_TIMEOUT' : 'DNS_FAILED');
  }
  // Block the entire target if any returned A/AAAA address is non-public.
  if (addresses.some(address => !isPublicAddress(address))) throw new InspectionError('BLOCKED_TARGET');
  return addresses.map(address => ({ address, family: isIP(address) }));
}

export function connectTls(domain, addresses, { port = 443, timeoutMs = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    // Node's Happy Eyeballs implementation alternates the pinned families.
    // It falls back after 250 ms without performing another DNS lookup.
    const socket = tls.connect({
      host: domain, port, servername: domain, rejectUnauthorized: false,
      minVersion: 'TLSv1.2', ALPNProtocols: ['h2', 'http/1.1'],
      autoSelectFamily: true, autoSelectFamilyAttemptTimeout: 250,
      lookup: (_hostname, options, callback) => {
        if (options.all) callback(null, addresses.map(item => ({ ...item })));
        else callback(null, addresses[0].address, addresses[0].family);
      }
    });
    const timer = setTimeout(() => socket.destroy(new InspectionError('TLS_TIMEOUT')), timeoutMs);
    let endpoint = { address: null, family: null, port };
    socket.once('connect', () => {
      endpoint = { address: socket.remoteAddress, family: socket.remoteFamily, port: socket.remotePort };
    });
    socket.once('error', error => {
      clearTimeout(timer);
      const failure = tlsConnectionError(error);
      failure.connection = { ...endpoint, protocol: null, cipher: null, alpn: null, ephemeralKey: null,
        handshakeComplete: false, errorCode: failure.code,
        technicalError: typeof error.code === 'string' ? error.code : null };
      reject(failure);
    });
    socket.once('secureConnect', () => {
      try {
        const peer = socket.getPeerCertificate(true);
        const hostnameError = tls.checkServerIdentity(domain, peer);
        const chain = [];
        const seen = new Set();
        let current = peer;
        while (current?.raw && !seen.has(current.fingerprint256) && chain.length < 12) {
          seen.add(current.fingerprint256); chain.push(current.raw); current = current.issuerCertificate;
        }
        resolve({ chain, connection: {
          address: socket.remoteAddress, family: socket.remoteFamily, port,
          protocol: socket.getProtocol(), cipher: socket.getCipher(), alpn: socket.alpnProtocol || null,
          ephemeralKey: socket.getEphemeralKeyInfo(), authorized: socket.authorized,
          authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
          hostnameMatches: !hostnameError, hostnameError: hostnameError?.message || null
        } });
      } catch (error) { reject(error); }
      finally { clearTimeout(timer); socket.destroy(); }
    });
  });
}
