import dns from 'node:dns';
import net from 'node:net';

/**
 * ---------------------------------------------------------------------------
 * SSRF guard
 * ---------------------------------------------------------------------------
 * Real-world problem:
 *   Agar koi attacker endpoint URL me `http://169.254.169.254/latest/meta-data/`
 *   (AWS metadata) ya `http://localhost:6379` daal de, to HAMARA worker un
 *   internal services ko request bhejega. Ye SSRF (Server-Side Request
 *   Forgery) hai — cloud credentials, internal admin panels, DBs sab leak ho
 *   sakte hain.
 *
 * Concept:
 *   1. Scheme check      — sirf http/https (file://, gopher:// block)
 *   2. Credential check  — user:pass@ host block (phishing of our worker)
 *   3. DNS resolution    — hostname ko IP me badlo (DNS rebinding ka first step)
 *   4. IP range check    — private / loopback / link-local / metadata IPs block
 *
 * NOTE: Registration-time check is necessary but NOT sufficient — DNS can
 * change between check and delivery (DNS rebinding). Phase 3 (worker) will
 * re-run this check right before every request and also on every redirect hop.
 * ---------------------------------------------------------------------------
 */

// Ranges we must never talk to.
const BLOCKED_RANGES = [
  { label: 'loopback', test: (o) => o[0] === 127 },
  { label: 'private-10', test: (o) => o[0] === 10 },
  { label: 'private-172', test: (o) => o[0] === 172 && o[1] >= 16 && o[1] <= 31 },
  { label: 'private-192', test: (o) => o[0] === 192 && o[1] === 168 },
  { label: 'link-local', test: (o) => o[0] === 169 && o[1] === 254 }, // incl. 169.254.169.254
  { label: 'unspecified', test: (o) => o[0] === 0 },
  { label: 'cgnat', test: (o) => o[0] === 100 && o[1] >= 64 && o[1] <= 127 },
  { label: 'broadcast', test: (o) => o[0] === 255 },
];

function classifyIPv4(ip) {
  const octets = ip.split('.').map(Number);
  if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return { blocked: true, reason: 'invalid-ipv4' };
  }
  for (const range of BLOCKED_RANGES) {
    if (range.test(octets)) return { blocked: true, reason: range.label };
  }
  return { blocked: false, reason: null };
}

function classifyIPv6(ip) {
  const lower = ip.toLowerCase().replace(/^\[|\]$/g, '');
  // IPv4-mapped IPv6 (::ffff:a.b.c.d) — unwrap and classify as IPv4.
  const v4Mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (v4Mapped) return classifyIPv4(v4Mapped[1]);

  if (lower === '::1') return { blocked: true, reason: 'loopback' };
  if (lower === '::') return { blocked: true, reason: 'unspecified' };
  if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) {
    return { blocked: true, reason: 'link-local' }; // fe80::/10
  }
  if (lower.startsWith('fc') || lower.startsWith('fd')) {
    return { blocked: true, reason: 'private-ula' }; // fc00::/7
  }
  return { blocked: false, reason: null };
}

export function classifyIp(ip) {
  return net.isIPv6(ip) ? classifyIPv6(ip) : classifyIPv4(ip);
}

/**
 * Validate URL shape (no DNS yet) — cheap check usable in zod schemas.
 * Returns { ok: true, url: URL } or { ok: false, reason }.
 */
export function checkUrlShape(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return { ok: false, reason: 'invalid-url' };
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { ok: false, reason: `protocol-not-allowed:${url.protocol}` };
  }
  if (url.username || url.password) {
    return { ok: false, reason: 'credentials-in-url-not-allowed' };
  }
  if (!url.hostname) {
    return { ok: false, reason: 'missing-host' };
  }
  return { ok: true, url };
}

/**
 * Full SSRF check: shape + DNS resolve + IP classification.
 * Uses dns.lookup(all=true) so every A/AAAA record is checked — attacker
 * ko ek public + ek private record rakhne se bachne ke liye.
 */
export async function assertSafeUrl(rawUrl) {
  const shape = checkUrlShape(rawUrl);
  if (!shape.ok) return shape;

  const hostname = shape.url.hostname;
  let addresses;

  // IP literal host — classify directly, no DNS needed.
  if (net.isIP(hostname)) {
    addresses = [{ address: hostname }];
  } else {
    try {
      addresses = await dns.promises.lookup(hostname, { all: true, verbatim: true });
    } catch (err) {
      return { ok: false, reason: `dns-lookup-failed:${err.code || err.message}` };
    }
    if (!addresses.length) return { ok: false, reason: 'dns-no-records' };
  }

  for (const { address } of addresses) {
    const verdict = classifyIp(address);
    if (verdict.blocked) {
      return { ok: false, reason: `blocked-ip:${verdict.reason}:${address}` };
    }
  }

  return {
    ok: true,
    url: shape.url.toString(),
    resolvedIp: addresses[0].address,
    resolvedAddresses: addresses.map((a) => a.address),
  };
}
