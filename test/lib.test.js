import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeDomain, isPublicIPv4, isPublicIPv6, isPublicAddress, classifyPolicies } from '../lib.js';

test('normalisiert Domains und IDN', () => {
  assert.equal(normalizeDomain(' EXAMPLE.com. '), 'example.com');
  assert.equal(normalizeDomain('bücher.de'), 'xn--bcher-kva.de');
});
test('weist ungültige URLs, IPs, Ports und ungültige Namen zurück', () => {
  for (const value of [null, '', 'localhost', 'https://www.bild.de', 'example.com:443', '127.0.0.1', '[::1]', 'a..de', '-abc.de', 'a.de/path', 'a.de?x=1',
    'ftp://example.com', 'https://example.com:8443', 'https://user:password@example.com', 'https://127.0.0.1', 'https://[::1]',
    'https://127.1', 'https://localhost', 'https:example.com', 'https://example.com\\evil', 'https://']) assert.throws(() => normalizeDomain(value), value);
});
test('blockiert interne, reservierte und Dokumentationsadressen', () => {
  for (const ip of ['0.0.0.0', '10.1.1.1', '127.0.0.1', '169.254.169.254', '172.16.0.1', '172.31.255.255', '192.168.1.1', '100.64.0.1', '192.0.0.1', '192.0.2.1', '198.18.0.1', '198.51.100.1', '203.0.113.1', '224.0.0.1', '255.255.255.255', '::1']) assert.equal(isPublicIPv4(ip), false, ip);
  for (const ip of ['1.1.1.1', '8.8.8.8', '172.32.0.1', '93.184.216.34']) assert.equal(isPublicIPv4(ip), true, ip);
});
test('DV, OV und EV nur anhand eindeutiger Policy-OIDs', () => {
  assert.equal(classifyPolicies('Policy: 2.23.140.1.2.1').type, 'DV');
  assert.equal(classifyPolicies('Policy: 2.23.140.1.2.2').type, 'OV');
  assert.equal(classifyPolicies('Policy: 2.23.140.1.1\nPolicy: 2.23.140.1.2.2').type, 'EV');
  assert.equal(classifyPolicies('Subject: O=Example Inc\nPolicy: 1.2.3.4').type, 'UNKNOWN');
  assert.equal(classifyPolicies('Policy: 2.23.140.1.2.10').type, 'UNKNOWN');
});

test('IPv6 blocks local, reserved, documentation and transition addresses', () => {
  for (const ip of ['::', '::1', '0:0:0:0:0:0:0:1', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'fe80::1%eth0', 'fec0::1', 'ff02::1',
    '::ffff:127.0.0.1', '::ffff:8.8.8.8', '::ffff:7f00:1', '::127.0.0.1', '64:ff9b::7f00:1', '64:ff9b:1::1',
    '100::1', '2001::1', '2001:2::1', '2001:10::1', '2001:20::1', '2001:db8::1', '2002:7f00:1::1', '3fff::1', '3fff:fff::1',
    '3ffe::1', '4000::1', '8.8.8.8', 'not-an-ip']) assert.equal(isPublicIPv6(ip), false, ip);
  for (const ip of ['2606:4700:4700::1111', '2001:4860:4860::8888', '2a00:1450:4001:830::200e', '2001:200::1',
    '2606:4700:4700:0000:0000:0000:0000:1111', '2001:4860:4860::8888'.toUpperCase()]) assert.equal(isPublicIPv6(ip), true, ip);
  assert.equal(isPublicAddress('8.8.8.8'), true);
  assert.equal(isPublicAddress('2606:4700:4700::1111'), true);
  assert.equal(isPublicAddress('::ffff:10.0.0.1'), false);
});
