// Local findings are kept separate from the TLS stack's chain-wide verdict.
// Do not call every certificate invalid merely because its chain is untrusted.
function verifies(cert, key) {
  try { return cert.verify(key); } catch { return null; }
}

export function assessCertificates(chain, connection, now = Date.now(), links = []) {
  const certificates = chain.map((cert, index) => {
    const issues = [];
    if (now < Date.parse(cert.validFrom)) issues.push('NOT_YET_VALID');
    if (now > Date.parse(cert.validTo)) issues.push('EXPIRED');
    if (index === 0 && !connection.hostnameMatches) issues.push('HOSTNAME_MISMATCH');
    if (index > 0 && !cert.ca) issues.push('INVALID_CA');
    if (chain[index + 1] && links[index + 1] !== 'rootVariant' && verifies(cert, chain[index + 1].publicKey) === false) issues.push('INVALID_SIGNATURE');
    const child = chain[index - 1];
    const intermediate = index > 0 && cert.ca && cert.subject !== cert.issuer
      && child.issuer === cert.subject && verifies(child, cert.publicKey) === true;
    return { selfSigned: cert.subject === cert.issuer && verifies(cert, cert.publicKey) === true, intermediate, issues };
  });
  const technicalCode = connection.authorizationError;
  if (!connection.authorized && technicalCode === 'SELF_SIGNED_CERT_IN_CHAIN') {
    const root = certificates.findIndex((cert, index) => index > 0 && cert.selfSigned && chain[index].ca);
    if (root !== -1) certificates[root].issues.push('UNTRUSTED_ROOT');
  }
  if (!connection.authorized && technicalCode === 'DEPTH_ZERO_SELF_SIGNED_CERT' && certificates[0]?.selfSigned) {
    certificates[0].issues.push('UNTRUSTED_SELF_SIGNED');
  }
  const mapping = {
    CERT_HAS_EXPIRED: 'EXPIRED', CERT_NOT_YET_VALID: 'NOT_YET_VALID',
    ERR_TLS_CERT_ALTNAME_INVALID: 'HOSTNAME_MISMATCH', INVALID_CA: 'INVALID_CA',
    CERT_SIGNATURE_FAILURE: 'INVALID_SIGNATURE', SELF_SIGNED_CERT_IN_CHAIN: 'UNTRUSTED_ROOT',
    DEPTH_ZERO_SELF_SIGNED_CERT: 'UNTRUSTED_SELF_SIGNED'
  };
  const issue = mapping[technicalCode];
  const certificateIndexes = certificates.flatMap((cert, index) => issue && cert.issues.includes(issue) ? [index] : []);
  return {
    certificates,
    authorization: connection.authorized ? null : {
      code: certificateIndexes.length ? issue : 'CHAIN_TRUST', certificateIndexes, technicalCode
    }
  };
}
