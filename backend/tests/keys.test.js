import test from 'node:test';
import assert from 'node:assert/strict';
import { generateApiKey, generateEndpointSecret, hashToken, tokenPrefix } from '../src/utils/keys.js';

test('generated API key has prefix and high entropy', () => {
  const key = generateApiKey();
  assert.ok(key.startsWith('wk_live_'));
  // 32 bytes base64url ≈ 43 chars
  assert.ok(key.length >= 40);
});

test('endpoint secret uses whsec_ prefix', () => {
  assert.ok(generateEndpointSecret().startsWith('whsec_'));
});

test('two generations are unique', () => {
  assert.notEqual(generateApiKey(), generateApiKey());
});

test('hashToken is deterministic sha256 hex', () => {
  const key = generateApiKey();
  assert.equal(hashToken(key), hashToken(key));
  assert.match(hashToken(key), /^[0-9a-f]{64}$/);
});

test('tokenPrefix is short and non-reversible-ish (no full key)', () => {
  const key = generateApiKey();
  const prefix = tokenPrefix(key);
  assert.ok(prefix.length < key.length);
  assert.ok(key.startsWith(prefix));
});
