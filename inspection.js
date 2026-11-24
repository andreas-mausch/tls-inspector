import { X509Certificate } from 'node:crypto';
import { classifyPolicies, InspectionError } from './lib.js';
import { resolvePublicAddresses, connectTls } from './network.js';
import { assessCertificates } from './certificate-assessment.js';
import { completeChain } from './chain-completion.js';
import { certificateMetadata, trustStore } from './openssl.js';

export async function inspect({ domain, port }, { allowPrivate = false } = {}) {
  const addresses = await resolvePublicAddresses(domain, { allowPrivate });
  let result;
  try { result = await connectTls(domain, addresses, { port }); }
  catch (error) {
    if (error.connection) error.partial = { domain, checkedAt: new Date().toISOString(), connection: error.connection, certificates: [] };
    throw error;
  }
  if (!result.chain.length) throw new InspectionError('NO_CERTIFICATE');
  const now = Date.now();
  const summary = pem => {
    const cert = new X509Certificate(pem);
    return { pem, subject: cert.subject, issuer: cert.issuer, fingerprint256: cert.fingerprint256 };
  };
  const serverChain = { ...result.serverChain, certificates: result.chain.map(summary) };
  const validatedChain = result.validatedChain.map(summary);
  const completed = completeChain(result.chain.map(raw => new X509Certificate(raw)));
  const assessment = assessCertificates(completed.certificates, result.connection, now, completed.links);
  const certificates = completed.certificates.map((cert, index) => {
    const pem = cert.toString();
    const { text, signatureAlgorithm, policies } = certificateMetadata(pem);
    const key = cert.publicKey;
    const validation = classifyPolicies(policies);
    return {
      subject: cert.subject, issuer: cert.issuer, serialNumber: cert.serialNumber,
      validFrom: cert.validFrom, validTo: cert.validTo,
      fingerprint: cert.fingerprint, fingerprint256: cert.fingerprint256, fingerprint512: cert.fingerprint512,
      subjectAltName: cert.subjectAltName || null, keyUsage: cert.keyUsage || [], ca: cert.ca,
      publicKey: { type: key.asymmetricKeyType, details: JSON.parse(JSON.stringify(key.asymmetricKeyDetails || {}, (_, value) => typeof value === 'bigint' ? value.toString() : value)) },
      signatureAlgorithm, validation: cert.ca ? { ...validation, type: 'NA', evidence: null } : validation,
      ...assessment.certificates[index], pem, text,
      source: completed.sources[index], chainLink: completed.links[index], inTrustStore: completed.inTrustStore[index]
    };
  });
  const leaf = certificates[0];
  return { domain, checkedAt: new Date(now).toISOString(), connection: result.connection, certificates, serverChain, validatedChain, trustStore: trustStore().path, diagnostics: { authorization: assessment.authorization }, validity: { validNow: now >= Date.parse(leaf.validFrom) && now <= Date.parse(leaf.validTo), daysRemaining: Math.ceil((Date.parse(leaf.validTo) - now) / 86400000) }, limitations: ['limitRevocation', 'limitHandshake', 'limitTrust', 'limitNetwork'] };
}
