import koffi from 'koffi';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import { isIP } from 'node:net';

// Explicit shared libraries, never Node's private OpenSSL symbols.
const names = process.platform === 'linux' ? ['libssl.so.3', 'libcrypto.so.3']
  : process.platform === 'darwin' ? ['libssl.3.dylib', 'libcrypto.3.dylib']
  : ['libssl-3-x64.dll', 'libcrypto-3-x64.dll'];
// deep: RTLD_DEEPBIND, because official Node images statically link OpenSSL and
// export its symbols globally; without it the dynamic linker binds the system
// libraries' internal references to Node's copy, silently mixing two OpenSSL
// runtimes, which breaks TLS 1.2 ECDHE handshakes. The flag is Linux/FreeBSD
// only and ignored elsewhere.
const ssl = koffi.load(process.env.OPENSSL_SSL_LIBRARY || names[0], { deep: true });
const crypto = koffi.load(process.env.OPENSSL_CRYPTO_LIBRARY || names[1], { deep: true });
const bind = (lib, declarations) => Object.fromEntries(declarations.map(declaration => {
  const fn = lib.func(declaration);
  const head = declaration.slice(0, declaration.indexOf('('));
  return [head.slice(head.lastIndexOf(' ') + 1).replaceAll('*', ''), fn];
}));
export const native = {
  ...bind(ssl, [
    'void *TLS_client_method(void)', 'void *SSL_CTX_new(void *method)', 'void SSL_CTX_free(void *ctx)',
    'long SSL_CTX_ctrl(void *ctx, int cmd, long larg, void *parg)',
    'void *SSL_new(void *ctx)', 'void SSL_free(void *ssl)', 'void SSL_set_bio(void *ssl, void *read, void *write)',
    'void SSL_set_connect_state(void *ssl)', 'long SSL_ctrl(void *ssl, int cmd, long larg, void *parg)',
    'int SSL_set_alpn_protos(void *ssl, const void *protos, unsigned int len)',
    'int SSL_do_handshake(void *ssl)', 'int SSL_get_error(void *ssl, int ret)',
    'void *SSL_get1_peer_certificate(void *ssl)', 'void *SSL_get_peer_cert_chain(void *ssl)',
    'const char *SSL_get_version(void *ssl)', 'void *SSL_get_current_cipher(void *ssl)',
    'const char *SSL_CIPHER_get_name(void *cipher)', 'const char *SSL_CIPHER_standard_name(void *cipher)',
    'int SSL_CIPHER_get_bits(void *cipher, void *alg_bits)',
    'void SSL_get0_alpn_selected(void *ssl, _Out_ void **data, _Out_ unsigned int *len)',
    'const char *SSL_group_to_name(void *ssl, int id)'
  ]),
  ...bind(crypto, [
    'void *BIO_s_mem(void)', 'void *BIO_new(void *method)', 'int BIO_free(void *bio)',
    'void *BIO_new_mem_buf(const void *buf, int len)', 'int BIO_write(void *bio, const void *buf, int len)',
    'int BIO_read(void *bio, void *buf, int len)', 'long BIO_ctrl(void *bio, int cmd, long larg, void *parg)',
    'void *PEM_read_bio_X509(void *bio, void *out, void *callback, void *userdata)',
    'int PEM_write_bio_X509(void *bio, void *cert)', 'void X509_free(void *cert)',
    'int X509_print_ex(void *bio, void *cert, unsigned long names, unsigned long certflags)',
    'int X509_get_signature_nid(void *cert)', 'const char *OBJ_nid2ln(int nid)', 'int OBJ_txt2nid(const char *name)',
    'int OBJ_obj2txt(void *buf, int len, void *obj, int numeric)',
    'void *X509_get_ext_d2i(void *cert, int nid, void *crit, void *index)', 'void CERTIFICATEPOLICIES_free(void *policies)',
    'int OPENSSL_sk_num(void *stack)', 'void *OPENSSL_sk_value(void *stack, int index)',
    'void *OPENSSL_sk_new_null(void)', 'int OPENSSL_sk_push(void *stack, void *value)', 'void OPENSSL_sk_free(void *stack)',
    'void *X509_STORE_new(void)', 'void X509_STORE_free(void *store)', 'int X509_STORE_add_cert(void *store, void *cert)',
    'void *X509_STORE_CTX_new(void)', 'void X509_STORE_CTX_free(void *ctx)',
    'int X509_STORE_CTX_init(void *ctx, void *store, void *leaf, void *untrusted)',
    'int X509_STORE_CTX_set_purpose(void *ctx, int purpose)', 'int X509_verify_cert(void *ctx)',
    'void *X509_STORE_CTX_get0_param(void *ctx)', 'void X509_VERIFY_PARAM_set_auth_level(void *param, int level)',
    'int X509_STORE_CTX_get_error(void *ctx)', 'int X509_STORE_CTX_get_error_depth(void *ctx)',
    'const char *X509_verify_cert_error_string(long error)', 'void *X509_STORE_CTX_get0_chain(void *ctx)',
    'int X509_check_host(void *cert, const char *name, size_t len, unsigned int flags, void *peername)',
    'int X509_check_ip_asc(void *cert, const char *ip, unsigned int flags)',
    'unsigned long ERR_get_error(void)', 'void ERR_clear_error(void)',
    'const char *ERR_reason_error_string(unsigned long code)',
    'int EVP_PKEY_get_bits(void *key)', 'int EVP_PKEY_get_base_id(void *key)', 'void EVP_PKEY_free(void *key)'
  ])
};

export function readBio(bio, limit = 512 * 1024) {
  const pending = native.BIO_ctrl(bio, 10, 0, null); // BIO_CTRL_PENDING
  if (pending < 0 || pending > limit) throw new Error('OPENSSL_OUTPUT_LIMIT');
  const buffer = Buffer.alloc(pending);
  const count = pending ? native.BIO_read(bio, buffer, pending) : 0;
  if (count < 0) throw new Error('OPENSSL_BIO_READ');
  return buffer.subarray(0, count);
}

export function certificatePem(pointer) {
  const bio = native.BIO_new(native.BIO_s_mem());
  if (!bio) throw new Error('OPENSSL_ALLOCATION');
  try {
    if (native.PEM_write_bio_X509(bio, pointer) !== 1) throw new Error('OPENSSL_CERTIFICATE');
    return readBio(bio).toString('ascii');
  } finally { native.BIO_free(bio); }
}

export function stackCertificates(stack) {
  if (!stack) return [];
  const count = native.OPENSSL_sk_num(stack);
  if (count < 0 || count > 12) throw new Error('OPENSSL_CHAIN_LIMIT');
  return Array.from({ length: count }, (_, index) => certificatePem(native.OPENSSL_sk_value(stack, index)));
}

export function certificateMetadata(pem) {
  const buffer = Buffer.from(pem);
  const input = native.BIO_new_mem_buf(buffer, buffer.length);
  let cert, output, policies;
  try {
    cert = native.PEM_read_bio_X509(input, null, null, null);
    if (!cert) throw new Error('OPENSSL_CERTIFICATE');
    const signatureAlgorithm = native.OBJ_nid2ln(native.X509_get_signature_nid(cert));
    policies = native.X509_get_ext_d2i(cert, native.OBJ_txt2nid('certificatePolicies'), null, null);
    const oids = [];
    if (policies) {
      const count = native.OPENSSL_sk_num(policies);
      if (count > 256) throw new Error('OPENSSL_POLICY_LIMIT');
      for (let i = 0; i < count; i++) {
        // POLICYINFO's first public field is ASN1_OBJECT *policyid.
        const info = native.OPENSSL_sk_value(policies, i);
        const oid = koffi.decode(info, 'void *');
        const length = native.OBJ_obj2txt(null, 0, oid, 1);
        if (length <= 0 || length > 4096) throw new Error('OPENSSL_OID_LIMIT');
        const text = Buffer.alloc(length + 1);
        native.OBJ_obj2txt(text, text.length, oid, 1);
        oids.push(text.subarray(0, length).toString('ascii'));
      }
    }
    output = native.BIO_new(native.BIO_s_mem());
    if (!output || native.X509_print_ex(output, cert, 0, 0) !== 1) throw new Error('OPENSSL_CERTIFICATE');
    return { signatureAlgorithm, policies: [...new Set(oids)], text: readBio(output).toString('utf8') };
  } finally {
    if (policies) native.CERTIFICATEPOLICIES_free(policies);
    if (output) native.BIO_free(output);
    if (cert) native.X509_free(cert);
    if (input) native.BIO_free(input);
    native.ERR_clear_error();
  }
}

let trust;
export function trustStore() {
  if (trust) return trust;
  const path = process.env.TLS_CA_FILE || (process.platform === 'linux' ? '/etc/ssl/certs/ca-certificates.crt' : null);
  if (!path) throw new Error('Set TLS_CA_FILE to an explicit PEM CA bundle');
  const buffer = readFileSync(path);
  const bio = native.BIO_new_mem_buf(buffer, buffer.length);
  const store = native.X509_STORE_new();
  const certificates = [];
  if (!bio || !store) throw new Error('OPENSSL_ALLOCATION');
  try {
    let cert;
    while ((cert = native.PEM_read_bio_X509(bio, null, null, null))) {
      try {
        if (native.X509_STORE_add_cert(store, cert) !== 1) throw new Error('OPENSSL_TRUST_STORE');
        certificates.push(new X509Certificate(certificatePem(cert)));
      } finally { native.X509_free(cert); }
    }
    if (!certificates.length) throw new Error('EMPTY_TRUST_STORE');
    trust = { store, certificates, path };
    return trust;
  } catch (error) { native.X509_STORE_free(store); throw error; }
  finally { native.BIO_free(bio); native.ERR_clear_error(); }
}

const verificationCodes = {
  7: 'CERT_SIGNATURE_FAILURE', 9: 'CERT_NOT_YET_VALID', 10: 'CERT_HAS_EXPIRED',
  18: 'DEPTH_ZERO_SELF_SIGNED_CERT', 19: 'SELF_SIGNED_CERT_IN_CHAIN',
  20: 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 21: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  24: 'INVALID_CA', 79: 'INVALID_CA'
};
export function verifyPeer(session, domain, store = trustStore().store) {
  const leaf = native.SSL_get1_peer_certificate(session);
  if (!leaf) throw new Error('NO_CERTIFICATE');
  const ctx = native.X509_STORE_CTX_new();
  try {
    if (!ctx || native.X509_STORE_CTX_init(ctx, store, leaf, native.SSL_get_peer_cert_chain(session)) !== 1
      || native.X509_STORE_CTX_set_purpose(ctx, 2) !== 1) throw new Error('OPENSSL_VERIFY'); // X509_PURPOSE_SSL_SERVER
    native.X509_VERIFY_PARAM_set_auth_level(native.X509_STORE_CTX_get0_param(ctx), 2); // 112-bit minimum security
    const authorized = native.X509_verify_cert(ctx) === 1;
    const code = native.X509_STORE_CTX_get_error(ctx);
    const hostnameMatches = (isIP(domain) ? native.X509_check_ip_asc(leaf, domain, 0)
      : native.X509_check_host(leaf, domain, Buffer.byteLength(domain), 4, null)) === 1; // no partial wildcards
    return {
      authorized, authorizationError: authorized ? null : verificationCodes[code] || `X509_V_ERR_${code}`,
      verification: { code, depth: native.X509_STORE_CTX_get_error_depth(ctx), message: native.X509_verify_cert_error_string(code) },
      hostnameMatches, hostnameError: hostnameMatches ? null : 'Certificate does not match the requested domain',
      // A failed build is NOT presented as a validated chain.
      validatedChain: authorized ? stackCertificates(native.X509_STORE_CTX_get0_chain(ctx)) : []
    };
  } finally { if (ctx) native.X509_STORE_CTX_free(ctx); native.X509_free(leaf); }
}

export function negotiated(session) {
  const cipher = native.SSL_get_current_cipher(session);
  const data = [null], length = [0];
  native.SSL_get0_alpn_selected(session, data, length);
  const group = native.SSL_ctrl(session, 134, 0, null); // SSL_CTRL_GET_NEGOTIATED_GROUP
  const name = group ? native.SSL_group_to_name(session, group) : null;
  let ephemeralKey = name ? { type: null, name } : null;
  const pointer = Buffer.alloc(koffi.sizeof('void *'));
  if (native.SSL_ctrl(session, 109, 0, pointer) === 1) { // SSL_CTRL_GET_PEER_TMP_KEY
    const key = koffi.decode(pointer, 'void *');
    try {
      const id = native.EVP_PKEY_get_base_id(key);
      const type = id === 28 || id === 920 ? 'DH' : [408, 1034, 1035].includes(id) ? 'ECDH' : null;
      ephemeralKey = { type, name, size: native.EVP_PKEY_get_bits(key) || null };
    } finally { native.EVP_PKEY_free(key); }
  }
  return {
    protocol: native.SSL_get_version(session),
    cipher: { name: native.SSL_CIPHER_get_name(cipher), standardName: native.SSL_CIPHER_standard_name(cipher), bits: native.SSL_CIPHER_get_bits(cipher, null) },
    alpn: length[0] ? Buffer.from(koffi.decode(data[0], 'uint8_t', length[0])).toString('ascii') : null,
    ephemeralKey
  };
}

export function opensslErrors() {
  const errors = [];
  let code;
  while ((code = native.ERR_get_error())) errors.push({ code, reason: code & 0x7fffff, message: native.ERR_reason_error_string(code) });
  return errors;
}
