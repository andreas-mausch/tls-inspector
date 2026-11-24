export function tlsChainPem(certificates) {
  return certificates.filter(cert => cert.source === 'tls').map(cert => `${cert.pem.trim()}\n`).join('');
}
