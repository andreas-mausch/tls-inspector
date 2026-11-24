import net from 'node:net';
import koffi from 'koffi';
import { native, readBio } from '../openssl.js';

const platform = process.platform;
const ssl = koffi.load(process.env.OPENSSL_SSL_LIBRARY || (platform === 'linux' ? 'libssl.so.3'
  : platform === 'darwin' ? 'libssl.3.dylib' : 'libssl-3-x64.dll'));
const crypto = koffi.load(process.env.OPENSSL_CRYPTO_LIBRARY || (platform === 'linux' ? 'libcrypto.so.3'
  : platform === 'darwin' ? 'libcrypto.3.dylib' : 'libcrypto-3-x64.dll'));
const method = ssl.func('void *TLS_server_method(void)');
const useCert = ssl.func('int SSL_CTX_use_certificate(void *ctx, void *cert)');
const useKey = ssl.func('int SSL_CTX_use_PrivateKey(void *ctx, void *key)');
const accept = ssl.func('void SSL_set_accept_state(void *ssl)');
const sni = ssl.func('const char *SSL_get_servername(void *ssl, int type)');
const readKey = crypto.func('void *PEM_read_bio_PrivateKey(void *bio, void *out, void *callback, void *userdata)');

export function createTlsTestServer(credentials, connected) {
  const ctx = native.SSL_CTX_new(method());
  const readPem = (pem, reader, use, free) => {
    const buffer = Buffer.from(pem);
    const bio = native.BIO_new_mem_buf(buffer, buffer.length);
    const pointer = reader(bio, null, null, null);
    try { if (!pointer || use(ctx, pointer) !== 1) throw new Error('TEST_CREDENTIALS'); }
    finally { if (pointer) free(pointer); native.BIO_free(bio); }
  };
  readPem(credentials.cert, native.PEM_read_bio_X509, useCert, native.X509_free);
  readPem(credentials.key, readKey, useKey, native.EVP_PKEY_free);
  const server = net.createServer(socket => {
    const session = native.SSL_new(ctx);
    const input = native.BIO_new(native.BIO_s_mem()), output = native.BIO_new(native.BIO_s_mem());
    native.SSL_set_bio(session, input, output); accept(session);
    let done = false;
    socket.on('data', data => {
      if (done) return;
      native.BIO_write(input, data, data.length);
      native.ERR_clear_error();
      const ret = native.SSL_do_handshake(session);
      const error = ret === 1 ? 0 : native.SSL_get_error(session, ret);
      const bytes = readBio(output);
      if (bytes.length) socket.write(bytes);
      if (ret === 1) { done = true; socket.servername = sni(session, 0); connected(socket); }
      else if (error !== 2 && error !== 3) socket.destroy();
    });
    socket.on('error', () => {});
    socket.once('close', () => native.SSL_free(session));
  });
  server.once('close', () => native.SSL_CTX_free(ctx));
  return server;
}
