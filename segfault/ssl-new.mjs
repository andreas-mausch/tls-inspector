// Minimal repro: SSL_new crashes when called through koffi on Node 22
// against system OpenSSL. SSL_CTX_new returns an apparently valid
// pointer; the fault happens inside the first SSL_new call.
import koffi from 'koffi';

const ssl = koffi.load('libssl.so.3');
const TLS_client_method = ssl.func('void *TLS_client_method(void)');
const SSL_CTX_new = ssl.func('void *SSL_CTX_new(void *method)');
const SSL_new = ssl.func('void *SSL_new(void *ctx)');

const ctx = SSL_CTX_new(TLS_client_method());
process.stdout.write(`node ${process.version} ctx=${ctx}\n`);
const session = SSL_new(ctx); // SIGSEGV on Node 22 + OpenSSL 3.5 (Debian trixie)
process.stdout.write(`session=${session}\n`);

