import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyIp, checkUrlShape, assertSafeUrl } from '../src/utils/ssrf.js';

test('classifyIp blocks IPv4 private/loopback/metadata ranges', () => {
  const blocked = [
    '127.0.0.1',
    '10.1.2.3',
    '172.16.0.1',
    '172.31.255.255',
    '192.168.1.1',
    '169.254.169.254', // AWS/GCP/Azure metadata
    '0.0.0.0',
    '100.64.0.1', // CGNAT
    '255.255.255.255',
  ];
  for (const ip of blocked) {
    assert.equal(classifyIp(ip).blocked, true, `${ip} should be blocked`);
  }
});

test('classifyIp allows public IPv4', () => {
  for (const ip of ['8.8.8.8', '1.1.1.1', '172.32.0.1', '172.15.0.1']) {
    assert.equal(classifyIp(ip).blocked, false, `${ip} should be allowed`);
  }
});

test('classifyIp handles IPv6 + IPv4-mapped forms', () => {
  assert.equal(classifyIp('::1').blocked, true);
  assert.equal(classifyIp('fe80::1').blocked, true);
  assert.equal(classifyIp('fd00::1').blocked, true);
  assert.equal(classifyIp('::ffff:127.0.0.1').blocked, true); // mapped loopback
  assert.equal(classifyIp('::ffff:8.8.8.8').blocked, false);
  assert.equal(classifyIp('2606:4700:4700::1111').blocked, false);
});

test('checkUrlShape rejects non-http protocols and embedded credentials', () => {
  assert.equal(checkUrlShape('file:///etc/passwd').ok, false);
  assert.equal(checkUrlShape('gopher://x').ok, false);
  assert.equal(checkUrlShape('http://user:pass@example.com').ok, false);
  assert.equal(checkUrlShape('not a url').ok, false);
  assert.equal(checkUrlShape('https://example.com/hook').ok, true);
});

test('assertSafeUrl blocks localhost hostname via DNS', async () => {
  const res = await assertSafeUrl('http://localhost:3000/hook');
  assert.equal(res.ok, false);
  assert.match(res.reason, /blocked-ip/);
});

test('assertSafeUrl blocks IP-literal private URLs without DNS', async () => {
  const res = await assertSafeUrl('http://192.168.0.10/admin');
  assert.equal(res.ok, false);
  assert.match(res.reason, /private-192/);
});

test('assertSafeUrl allows a public hostname', async () => {
  const res = await assertSafeUrl('https://example.com/webhook');
  assert.equal(res.ok, true, res.reason);
  assert.ok(res.resolvedIp);
});
