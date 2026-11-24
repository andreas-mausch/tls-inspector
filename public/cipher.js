export function cipherProperties(cipher) {
  const name = cipher?.standardName || cipher?.name || '';
  if (/CHACHA20[_-]POLY1305/.test(name)) return { description: 'cipherBriefChaCha', bits: 256, aead: true };
  const aes = name.match(/AES[_-]?(128|256)[_-](GCM|CCM(?:_8)?|CBC)/);
  if (aes) return { description: `cipherBrief${aes[2].startsWith('CCM') ? 'CCM' : aes[2]}`, bits: Number(aes[1]), aead: aes[2] !== 'CBC', legacy: aes[2] === 'CBC' };
  // OpenSSL uses AES128-SHA / AES256-SHA for older CBC suites.
  const cbc = name.match(/AES(128|256)-SHA/);
  if (cbc) return { description: 'cipherBriefCBC', bits: Number(cbc[1]), aead: false, legacy: true };
  if (/RC4|3DES|DES-CBC3/.test(name)) return { description: 'cipherBriefLegacy', legacy: true };
  return { description: 'cipherBriefUnknown' };
}
