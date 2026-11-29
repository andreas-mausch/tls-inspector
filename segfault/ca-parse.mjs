// Bug 1: parsing the Debian bookworm CA bundle (bundled under certs/,
// sha256 e9c7b63ee2623386e9b0a3ee32f499d01a8ea23dc83b8383ddff9f8e749543b7)
// corrupts the heap; the next free() aborts with SIGSEGV, reliably after
// a few hundred certificates' worth of churn on OpenSSL 3.0.x. The tiny
// probe BIO only makes the corruption surface at a deterministic point.
// The bundle, not the individual certificates, is the trigger: every
// certificate parses fine on its own, and gc-bio.mjs crashes without any
// certificates at all.
import { readFileSync, writeSync } from 'node:fs';
import koffi from 'koffi';

const log = m => writeSync(1, m + '\n');
const crypto = koffi.load('libcrypto.so.3');
const BIO_s_mem = crypto.func('void *BIO_s_mem(void)');
const BIO_new = crypto.func('void *BIO_new(void *method)');
const BIO_free = crypto.func('int BIO_free(void *bio)');
const BIO_new_mem_buf = crypto.func('void *BIO_new_mem_buf(const void *buf, int len)');
const PEM_read_bio_X509 = crypto.func('void *PEM_read_bio_X509(void *bio, void *out, void *cb, void *u)');
const X509_free = crypto.func('void X509_free(void *cert)');

const buf = readFileSync(new URL('certs/ca-certificates.bookworm.crt', import.meta.url));
const bio = BIO_new_mem_buf(buf, buf.length);
let i = 0, cert;
while ((cert = PEM_read_bio_X509(bio, null, null, null))) {
  const probe = BIO_new(BIO_s_mem());
  BIO_free(probe); // SIGSEGV at i=3 on OpenSSL 3.0.x (bookworm)
  X509_free(cert);
  log(`cert ${i} ok`);
  i++;
}
log(`done: ${i} certificates`);
