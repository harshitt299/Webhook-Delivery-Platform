import crypto from 'node:crypto';

const API_KEY_PREFIX = 'wk_live_';
const SECRET_PREFIX = 'whsec_';
const KEY_BYTES = 32;

/**
 * Generate a high-entropy opaque token.
 * Format: <prefix>_<32 random bytes, base64url>
 */
function generateToken(prefix) {
  const raw = crypto.randomBytes(KEY_BYTES).toString('base64url');
  return `${prefix}${raw}`;
}

export function generateApiKey() {
  return generateToken(API_KEY_PREFIX);
}

export function generateEndpointSecret() {
  return generateToken(SECRET_PREFIX);
}

/**
 * API keys are stored hashed (same rule as passwords) so a DB dump
 * does not leak usable credentials.
 */
export function hashToken(raw) {
  return crypto.createHash('sha256').update(raw).digest('hex');
}

/** Safe-to-display identifier: prefix + first 8 chars of the random part. */
export function tokenPrefix(raw) {
  return raw.slice(0, API_KEY_PREFIX.length + 8);
}
