import tls from 'node:tls';
import { X509Certificate } from 'node:crypto';

let defaultRoots;
function trustedCertificates() {
  return defaultRoots ||= (tls.getCACertificates ? tls.getCACertificates('default') : tls.rootCertificates)
    .map(pem => new X509Certificate(pem));
}

// A display path with explicit same-key root transitions, not the validation path.
// Never fetch issuer URLs or infer server provenance from Node's peer chain.
export function completeChain(chain, roots = trustedCertificates()) {
  roots = [...new Map(roots.map(cert => [cert.fingerprint256, cert])).values()];
  const certificates = [...chain];
  const sources = chain.map(() => 'tls');
  const links = chain.map(() => 'issuer');
  const seen = new Set(chain.map(cert => cert.fingerprint256));
  while (certificates.length && certificates.length < 12) {
    const child = certificates.at(-1);
    if (child.subject === child.issuer && child.verify(child.publicKey)) break;
    const variants = roots.filter(root => {
      if (!root.ca || seen.has(root.fingerprint256) || root.subject !== child.subject || root.subject !== root.issuer) return false;
      try {
        const sameKey = root.publicKey.export({ type: 'spki', format: 'der' })
          .equals(child.publicKey.export({ type: 'spki', format: 'der' }));
        const previous = certificates.at(-2);
        return sameKey && root.verify(root.publicKey) && previous
          && previous.checkIssued(root) && previous.verify(root.publicKey);
      } catch { return false; }
    });
    if (variants.length === 1) {
      certificates.push(variants[0]); sources.push('local'); links.push('rootVariant');
      break;
    }
    if (variants.length > 1) break;
    const candidates = roots.filter(issuer => {
      if (!issuer.ca || seen.has(issuer.fingerprint256) || child.issuer !== issuer.subject) return false;
      try { return child.checkIssued(issuer) && child.verify(issuer.publicKey); } catch { return false; }
    });
    if (candidates.length !== 1) break;
    const issuer = candidates[0];
    certificates.push(issuer); sources.push('local'); links.push('issuer'); seen.add(issuer.fingerprint256);
  }
  const trustedFingerprints = new Set(roots.map(cert => cert.fingerprint256));
  return { certificates, sources, links, inTrustStore: certificates.map(cert => trustedFingerprints.has(cert.fingerprint256)) };
}
