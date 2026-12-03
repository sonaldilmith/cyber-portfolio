'use strict';

const test = require('node:test');
const assert = require('node:assert');
const forge = require('../iocforge.js');

test('refangs the common defanging conventions', () => {
  assert.strictEqual(forge.refang('evil[.]com'), 'evil.com');
  assert.strictEqual(forge.refang('hxxps://evil[.]com/a'), 'https://evil.com/a');
  assert.strictEqual(forge.refang('a[@]evil[.]com'), 'a@evil.com');
});

test('defangs indicators for safe sharing', () => {
  assert.strictEqual(forge.defang('https://evil.com/x'), 'hxxps://evil[.]com/x');
  assert.strictEqual(forge.defang('1.2.3.4'), '1[.]2[.]3[.]4');
  assert.strictEqual(forge.defang('a@evil.com'), 'a[@]evil[.]com');
});

test('rejects private and reserved IPv4 ranges', () => {
  for (const ip of ['10.1.2.3', '192.168.0.1', '172.16.5.5', '127.0.0.1', '169.254.1.1', '100.64.0.1']) {
    assert.strictEqual(forge.isNonRoutableIPv4(ip), true, `${ip} should be non-routable`);
  }
  assert.strictEqual(forge.isNonRoutableIPv4('45.155.204.117'), false);
});

test('validates IPv4 octet ranges', () => {
  assert.strictEqual(forge.isIPv4('255.255.255.255'), true);
  assert.strictEqual(forge.isIPv4('256.1.1.1'), false);
  assert.strictEqual(forge.isIPv4('1.2.3'), false);
});

test('does not treat filenames as domains', () => {
  for (const bad of ['invoice.pdf', 'payload.dll', 'archive.zip', 'script.ps1']) {
    assert.strictEqual(forge.isDomain(bad), false, `${bad} is a filename`);
  }
  assert.strictEqual(forge.isDomain('update-checker-cdn.xyz'), true);
});

test('extracts the full mix from a report', () => {
  const text = `
    Delivery from billing@secure-invoice-portal.co.uk
    link hxxps://secure-invoice-portal[.]co[.]uk/login
    resolves to 45.155.204[.]117 and 2a02:6ea0:c9a1::1f
    sha256 9f2c1e7a4b8d3f6e0a5c1b9d7e2f4a8c6b3d1e9f0a7c5b2d8e4f6a1c3b9d7e50
  `;
  const found = forge.extract(text);
  const types = found.map((i) => i.type);

  assert.ok(types.includes('email'));
  assert.ok(types.includes('url'));
  assert.ok(types.includes('ipv4'));
  assert.ok(types.includes('ipv6'), 'compressed IPv6 must be captured');
  assert.ok(types.includes('sha256'));
});

test('drops benign vendors and internal addresses', () => {
  const text = 'see www.microsoft.com, https://github.com/x/y, 192.168.1.5, 10.0.0.1, 127.0.0.1';
  const found = forge.extract(text);
  assert.deepStrictEqual(found, [], 'no indicators should survive the allowlist');
});

test('suppresses a domain that only appears inside an email', () => {
  const found = forge.extract('contact soc-tier1@ourdomain.org');
  assert.deepStrictEqual(found.map((i) => i.type), ['email']);
});

test('keeps a domain that also appears standalone', () => {
  const found = forge.extract('mail a@evil.com and also visit evil.com');
  const types = found.map((i) => i.type).sort();
  assert.deepStrictEqual(types, ['domain', 'email']);
});

test('produces a well-formed STIX 2.1 bundle', () => {
  const found = forge.extract('bad 45.155.204.117 hash 5d41402abc4b2a76b9719d911017c592');
  const bundle = forge.toStix(found, 'test.txt');

  assert.strictEqual(bundle.type, 'bundle');
  assert.strictEqual(bundle.spec_version, '2.1');
  assert.match(bundle.id, /^bundle--[0-9a-f-]{36}$/);
  assert.strictEqual(bundle.objects.length, found.length);

  for (const obj of bundle.objects) {
    assert.strictEqual(obj.type, 'indicator');
    assert.match(obj.id, /^indicator--[0-9a-f-]{36}$/);
    assert.strictEqual(obj.spec_version, '2.1');
    assert.match(obj.pattern, /^\[.+\]$/);
  }

  const ip = bundle.objects.find((o) => o.pattern.includes('ipv4-addr'));
  assert.ok(ip, 'IPv4 indicator must use the ipv4-addr object path');

  const file = bundle.objects.find((o) => o.pattern.includes('file:hashes'));
  assert.match(file.pattern, /'MD5'/);
});

test('STIX ids are deterministic across runs', () => {
  const found = forge.extract('evil.com');
  const a = forge.toStix(found, 'x').objects[0].id;
  const b = forge.toStix(found, 'x').objects[0].id;
  assert.strictEqual(a, b);
});
