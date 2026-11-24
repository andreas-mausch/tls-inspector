import test from 'node:test';
import assert from 'node:assert/strict';
import { assessCertificates } from '../certificate-assessment.js';

const now = Date.parse('2026-11-24');
const cert = (subject, issuer, ca = false, overrides = {}) => ({ subject, issuer, ca, validFrom: '2025-01-01', validTo: '2030-01-01', publicKey: subject, verify: key => key === issuer, ...overrides });
const chain = () => [cert('leaf', 'intermediate'), cert('intermediate', 'root', true), cert('root', 'root', true)];
const connection = (authorizationError = null) => ({ authorized: !authorizationError, authorizationError, hostnameMatches: true });

test('identifies an untrusted self-signed root without blaming leaf or intermediate', () => {
  const result = assessCertificates(chain(), connection('SELF_SIGNED_CERT_IN_CHAIN'), now);
  assert.deepEqual(result.certificates.map(cert => cert.issues), [[], [], ['UNTRUSTED_ROOT']]);
  assert.deepEqual(result.authorization.certificateIndexes, [2]);
  assert.equal(result.authorization.code, 'UNTRUSTED_ROOT');
});
test('a trusted self-signed root is not an error', () => {
  const result = assessCertificates(chain(), connection(), now);
  assert.equal(result.certificates[2].selfSigned, true);
  assert.deepEqual(result.certificates.map(cert => cert.issues), [[], [], []]);
  assert.equal(result.authorization, null);
});
test('labels intermediates only with a verified child and a distinct issuer', () => {
  const input = chain();
  assert.deepEqual(assessCertificates(input, connection(), now).certificates.map(cert => cert.intermediate), [false, true, false]);
  input[0].verify = () => false;
  assert.equal(assessCertificates(input, connection(), now).certificates[1].intermediate, false);
  input[0].verify = () => true;
  input[0].issuer = 'different issuer';
  assert.equal(assessCertificates(input, connection(), now).certificates[1].intermediate, false);
  input[0].issuer = 'intermediate';
  input[1].issuer = 'intermediate';
  assert.equal(assessCertificates(input, connection(), now).certificates[1].intermediate, false);
});
test('locates expired intermediate and leaf hostname mismatch separately', () => {
  const input = chain(); input[1].validTo = '2020-01-01';
  const result = assessCertificates(input, { ...connection('CERT_HAS_EXPIRED'), hostnameMatches: false }, now);
  assert.deepEqual(result.certificates.map(cert => cert.issues), [['HOSTNAME_MISMATCH'], ['EXPIRED'], []]);
  assert.deepEqual(result.authorization.certificateIndexes, [1]);
});
test('locates signature and CA errors without assuming chain-wide guilt', () => {
  const input = chain(); input[0].verify = () => false; input[1].ca = false;
  const result = assessCertificates(input, connection('CERT_SIGNATURE_FAILURE'), now);
  assert.deepEqual(result.certificates.map(cert => cert.issues), [['INVALID_SIGNATURE'], ['INVALID_CA'], []]);
  assert.deepEqual(result.authorization.certificateIndexes, [0]);
});
test('does not invent a culprit for incomplete or unattributed trust errors', () => {
  const result = assessCertificates([cert('leaf', 'missing')], connection('UNABLE_TO_VERIFY_LEAF_SIGNATURE'), now);
  assert.deepEqual(result.certificates[0].issues, []);
  assert.equal(result.authorization.code, 'CHAIN_TRUST');
  assert.deepEqual(result.authorization.certificateIndexes, []);
  const unverifiedRoot = chain(); unverifiedRoot[2].verify = () => false;
  assert.equal(assessCertificates(unverifiedRoot, connection('SELF_SIGNED_CERT_IN_CHAIN'), now).authorization.code, 'CHAIN_TRUST');
});
test('recognizes self-signed leaf and not-yet-valid certificate', () => {
  const input = [cert('leaf', 'leaf', false, { validFrom: '2027-01-01' })];
  const result = assessCertificates(input, connection('DEPTH_ZERO_SELF_SIGNED_CERT'), now);
  assert.deepEqual(result.certificates[0].issues, ['NOT_YET_VALID', 'UNTRUSTED_SELF_SIGNED']);
  assert.deepEqual(result.authorization.certificateIndexes, [0]);
});
