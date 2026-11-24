export function serverChainPem(certificates) {
  return certificates.filter(cert => cert.source === 'server').map(cert => `${cert.pem.trim()}\n`).join('');
}
