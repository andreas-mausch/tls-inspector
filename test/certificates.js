import koffi from 'koffi';
import { generateKeyPairSync } from 'node:crypto';
import { native, certificatePem } from '../openssl.js';

// Test fixtures are generated through libcrypto too, never the CLI.
const lib = koffi.load(process.env.OPENSSL_CRYPTO_LIBRARY || (process.platform === 'linux' ? 'libcrypto.so.3'
  : process.platform === 'darwin' ? 'libcrypto.3.dylib' : 'libcrypto-3-x64.dll'));
const api = {
  readKey: lib.func('void *PEM_read_bio_PrivateKey(void *bio, void *out, void *callback, void *data)'),
  newCert: lib.func('void *X509_new(void)'),
  version: lib.func('int X509_set_version(void *cert, long version)'),
  serial: lib.func('void *X509_get_serialNumber(void *cert)'),
  integer: lib.func('int ASN1_INTEGER_set(void *integer, long value)'),
  pubkey: lib.func('int X509_set_pubkey(void *cert, void *key)'),
  subject: lib.func('void *X509_get_subject_name(void *cert)'),
  name: lib.func('int X509_NAME_add_entry_by_txt(void *name, const char *field, int type, const void *bytes, int len, int loc, int set)'),
  issuer: lib.func('int X509_set_issuer_name(void *cert, void *issuer)'),
  before: lib.func('void *X509_getm_notBefore(void *cert)'),
  after: lib.func('void *X509_getm_notAfter(void *cert)'),
  time: lib.func('int ASN1_TIME_set_string(void *time, const char *text)'),
  hash: lib.func('void *EVP_sha256(void)'),
  sign: lib.func('int X509_sign(void *cert, void *key, void *md)'),
  extension: lib.func('void *X509V3_EXT_conf_nid(void *conf, void *ctx, int nid, const char *value)'),
  addExtension: lib.func('int X509_add_ext(void *cert, void *ext, int loc)'),
  freeExtension: lib.func('void X509_EXTENSION_free(void *ext)')
};

export function testCertificate({ expired = false, policies = false } = {}) {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const input = Buffer.from(keyPem);
  const bio = native.BIO_new_mem_buf(input, input.length);
  const key = api.readKey(bio, null, null, null);
  const cert = api.newCert();
  const check = value => { if (value !== 1) throw new Error('TEST_CERTIFICATE'); };
  try {
    check(api.version(cert, 2));
    check(api.integer(api.serial(cert), 1));
    check(api.pubkey(cert, key));
    const name = api.subject(cert), cn = Buffer.from('example.com');
    check(api.name(name, 'CN', 0x1000, cn, cn.length, -1, 0));
    check(api.issuer(cert, name));
    check(api.time(api.before(cert), '20000101000000Z'));
    check(api.time(api.after(cert), expired ? '20000102000000Z' : '20400101000000Z'));
    for (const [name, value] of [['basicConstraints', 'critical,CA:TRUE'], ['keyUsage', 'critical,digitalSignature,keyCertSign'],
      ['subjectAltName', 'DNS:example.com']]) {
      const ext = api.extension(null, null, native.OBJ_txt2nid(name), value);
      if (!ext) throw new Error('TEST_EXTENSION');
      try { check(api.addExtension(cert, ext, -1)); } finally { api.freeExtension(ext); }
    }
    // Encode policy extension as ASN.1 DER through a public extension API.
    if (policies) {
      const ext = api.extension(null, null, native.OBJ_txt2nid('certificatePolicies'), 'DER:30:0A:30:08:06:06:67:81:0C:01:02:01');
      if (!ext) throw new Error('TEST_POLICY');
      try { check(api.addExtension(cert, ext, -1)); } finally { api.freeExtension(ext); }
    }
    if (api.sign(cert, key, api.hash()) <= 0) throw new Error('TEST_SIGNATURE');
    return { key: keyPem, cert: certificatePem(cert) };
  } finally { native.X509_free(cert); native.EVP_PKEY_free(key); native.BIO_free(bio); }
}
