import { resolve4, resolve6, lookup } from 'node:dns/promises';
import { isIP, connect } from 'node:net';
import { native, readBio, stackCertificates, verifyPeer, negotiated, opensslErrors, trustStore } from './openssl.js';
import { InspectionError, isPublicAddress } from './lib.js';

export function tlsConnectionError(error) {
  if (error instanceof InspectionError) return error;
  const codes = [error?.code, ...(error?.errors || []).map(item => item.code)];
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

export async function resolvePublicAddresses(domain, { lookup4 = resolve4, lookup6 = resolve6, timeoutMs = 4000, allowPrivate = false, lookupLocal = lookup } = {}) {
  if (allowPrivate) {
    if (isIP(domain)) return [{ address: domain, family: isIP(domain) }];
    let addresses;
    try { addresses = await withDeadline(() => lookupLocal(domain, { all: true }), timeoutMs); }
    catch (error) { throw new InspectionError(error.code === 'DNS_TIMEOUT' ? 'DNS_TIMEOUT' : 'DNS_FAILED'); }
    if (!addresses.length || addresses.some(item => !isIP(item.address))) throw new InspectionError('DNS_FAILED');
    return addresses.map(item => ({ address: item.address, family: isIP(item.address) }));
  }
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

export function connectTls(domain, addresses, { port = 443, timeoutMs = 8000, store } = {}) {
  return new Promise((resolve, reject) => {
    // TCP only. TLS records pass through OpenSSL memory BIOs, not node:tls.
    const socket = connect({
      host: domain, port,
      autoSelectFamily: true, autoSelectFamilyAttemptTimeout: 250,
      lookup: (_hostname, options, callback) => {
        if (options.all) callback(null, addresses.map(item => ({ ...item })));
        else callback(null, addresses[0].address, addresses[0].family);
      }
    });
    let ctx, session, incoming, outgoing, settled = false, biosOwned = false;
    let received = 0;
    const timer = setTimeout(() => fail(new InspectionError('TLS_TIMEOUT')), timeoutMs);
    let endpoint = { address: null, family: null, port };
    function cleanup() {
      clearTimeout(timer); socket.destroy();
      if (session) native.SSL_free(session);
      if (!biosOwned) { if (incoming) native.BIO_free(incoming); if (outgoing) native.BIO_free(outgoing); }
      if (ctx) native.SSL_CTX_free(ctx);
      session = ctx = incoming = outgoing = null;
    }
    function fail(error) {
      if (settled) return;
      settled = true;
      const failure = tlsConnectionError(error);
      failure.connection = { ...endpoint, protocol: null, cipher: null, alpn: null, ephemeralKey: null,
        handshakeComplete: false, errorCode: failure.code,
        technicalError: typeof error.code === 'string' ? error.code : null };
      failure.connection.opensslErrors = error.opensslErrors || [];
      cleanup(); reject(failure);
    }
    function step() {
      try {
        native.ERR_clear_error();
        const ret = native.SSL_do_handshake(session);
        const sslError = ret === 1 ? 0 : native.SSL_get_error(session, ret);
        const errors = opensslErrors();
        const pending = readBio(outgoing);
        if (pending.length) socket.write(pending);
        if (socket.writableLength > 512 * 1024) throw new InspectionError('TLS_HANDSHAKE_FAILED');
        if (ret !== 1) {
          if (sslError === 2 || sslError === 3) return; // SSL_ERROR_WANT_READ / WRITE
          const reasons = errors.map(error => error.reason);
          // Numeric constants from OpenSSL sslerr.h; never interpret prose.
          const failure = new InspectionError(reasons.includes(394) ? 'TLS_DH_TOO_SMALL'
            : reasons.some(reason => [258, 396, 1070].includes(reason)) ? 'TLS_VERSION_UNSUPPORTED' : 'TLS_HANDSHAKE_FAILED');
          failure.opensslErrors = errors;
          throw failure;
        }
        const pem = stackCertificates(native.SSL_get_peer_cert_chain(session));
        const verification = verifyPeer(session, domain, store);
        const { validatedChain, ...checks } = verification;
        const result = { chain: pem, validatedChain,
          connection: { ...endpoint, ...negotiated(session), ...checks, handshakeComplete: true },
          serverChain: { status: 'captured', probe: 'same-openssl-handshake', ...endpoint, leafMatches: true, certificates: pem } };
        settled = true; cleanup(); resolve(result);
      } catch (error) { fail(error); }
    }
    socket.once('connect', () => {
      endpoint = { address: socket.remoteAddress, family: socket.remoteFamily, port: socket.remotePort };
      try {
        trustStore();
        ctx = native.SSL_CTX_new(native.TLS_client_method());
        if (!ctx || native.SSL_CTX_ctrl(ctx, 123, 0x0303, null) !== 1) throw new Error('OPENSSL_CONTEXT');
        session = native.SSL_new(ctx);
        incoming = native.BIO_new(native.BIO_s_mem()); outgoing = native.BIO_new(native.BIO_s_mem());
        if (!session || !incoming || !outgoing) throw new Error('OPENSSL_ALLOCATION');
        native.SSL_set_bio(session, incoming, outgoing);
        biosOwned = true;
        native.SSL_set_connect_state(session);
        const sni = Buffer.from(`${domain}\0`);
        if (!isIP(domain) && native.SSL_ctrl(session, 55, 0, sni) !== 1) throw new Error('OPENSSL_SNI');
        const alpn = Buffer.from([2, 104, 50, 8, 104, 116, 116, 112, 47, 49, 46, 49]);
        if (native.SSL_set_alpn_protos(session, alpn, alpn.length) !== 0) throw new Error('OPENSSL_ALPN');
        step();
      } catch (error) { fail(error); }
    });
    socket.once('error', fail);
    socket.once('end', () => fail(new InspectionError('TLS_CONNECTION_RESET')));
    socket.on('data', chunk => {
      if (settled) return;
      received += chunk.length;
      if (received > 512 * 1024) return fail(new InspectionError('TLS_HANDSHAKE_FAILED'));
      if (native.BIO_write(incoming, chunk, chunk.length) !== chunk.length) return fail(new InspectionError('TLS_HANDSHAKE_FAILED'));
      step();
    });
  });
}
