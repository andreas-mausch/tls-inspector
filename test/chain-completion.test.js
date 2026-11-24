import test from 'node:test';
import assert from 'node:assert/strict';
import { completeChain } from '../chain-completion.js';
import { assessCertificates } from '../certificate-assessment.js';

const cert = (subject, issuer, fingerprint256 = subject, key = subject) => ({
  subject, issuer, fingerprint256, ca: true, publicKey: key,
  checkIssued: parent => parent.subject === issuer,
  verify: publicKey => publicKey === issuer
});
test('appends a signature-verified local root with explicit provenance', () => {
  const leaf = cert('leaf', 'root'); const root = cert('root', 'root');
  const result = completeChain([leaf], [root, root]);
  assert.deepEqual(result.certificates, [leaf, root]);
  assert.deepEqual(result.sources, ['server', 'local']);
  assert.deepEqual(result.inTrustStore, [false, true]);
  assert.deepEqual(completeChain([leaf, root], []).inTrustStore, [false, false]);
  assert.deepEqual(completeChain([leaf, root], [root]).sources, ['server', 'server']);
});
test('does not guess issuers from names, ambiguous alternatives or cycles', () => {
  const leaf = cert('leaf', 'root');
  assert.equal(completeChain([leaf], [cert('root', 'root', 'wrong', 'wrong')]).certificates.length, 1);
  assert.equal(completeChain([leaf], [cert('root', 'root', 'a'), cert('root', 'root', 'b')]).certificates.length, 1);
  assert.equal(completeChain([cert('a', 'b')], [cert('b', 'a'), cert('a', 'b')]).certificates.length, 2);
});

test('links a verified same-key local root variant without treating it as the cross-sign issuer', () => {
  const key = { export: () => Buffer.from('shared-key') };
  const leaf = { ...cert('leaf', 'CA'), verify: candidate => candidate === key };
  const cross = { ...cert('CA', 'external'), publicKey: key, verify: () => false };
  const root = { ...cert('CA', 'CA', 'local-root'), publicKey: key, verify: candidate => candidate === key };
  const result = completeChain([leaf, cross], [root]);
  assert.deepEqual(result.certificates, [leaf, cross, root]);
  assert.deepEqual(result.links, ['issuer', 'issuer', 'rootVariant']);
  assert.equal(result.sources[2], 'local');
  assert.deepEqual(result.inTrustStore, [false, false, true]);
  const assessment = assessCertificates(result.certificates, { authorized: true, hostnameMatches: true }, Date.now(), result.links);
  assert.equal(assessment.certificates[1].issues.includes('INVALID_SIGNATURE'), false);
  assert.equal(assessment.certificates[2].selfSigned, true);
  const wrongRoot = { ...root, publicKey: { export: () => Buffer.from('different-key') } };
  assert.equal(completeChain([leaf, cross], [wrongRoot]).certificates.length, 2);
});
