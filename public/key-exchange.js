const hybrids = new Set(['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024']);
const classicalGroups = new Set(['X25519', 'X448', 'prime256v1', 'secp256r1', 'P-256', 'secp384r1', 'P-384', 'secp521r1', 'P-521']);

export function keyExchangeDescription(key) {
  if (hybrids.has(key?.name)) return 'exchangeBriefHybrid';
  if (key?.name === 'X25519Kyber768Draft00') return 'exchangeBriefDraft';
  if (classicalGroups.has(key?.name) || key?.type === 'ECDH') return 'exchangeBriefCurve';
  return key?.type === 'DH' ? 'exchangeBriefDH' : 'exchangeBriefGeneric';
}

export function keyExchangeProperties(key) {
  const hybrid = hybrids.has(key?.name);
  const draft = key?.name === 'X25519Kyber768Draft00';
  const classical = !hybrid && !draft && (classicalGroups.has(key?.name) || ['DH', 'ECDH'].includes(key?.type));
  return {
    postQuantum: hybrid ? 'yes' : classical ? 'no' : 'unknown',
    hybrid: hybrid || draft ? 'yes' : classical ? 'no' : 'unknown'
  };
}
