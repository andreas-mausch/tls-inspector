export function outsideValidatedPath(cert, result) {
  if (cert.source !== 'server' || !cert.fingerprint256 || result.connection?.authorized !== true
    || !result.validatedChain?.length || result.validatedChain.some(item => !item.fingerprint256)) return false;
  return !result.validatedChain.some(item => item.fingerprint256 === cert.fingerprint256);
}
