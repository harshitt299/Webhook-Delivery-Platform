import { Endpoint } from '../models/Endpoint.js';
import { generateEndpointSecret } from '../utils/keys.js';
import { assertSafeUrl } from '../utils/ssrf.js';
import { AppError } from '../middleware/error.js';

/**
 * Endpoint registration — yahin SSRF guard lagta hai.
 * Agar URL private IP resolve karta hai to document HI nahi banta,
 * isliye aage ka delivery pipeline unsafe URL ko kabhi touch nahi karega.
 */
export async function createEndpoint(ownerId, { url, description = '', events = ['*'] }) {
  const safety = await assertSafeUrl(url);
  if (!safety.ok) {
    throw new AppError(`Endpoint URL rejected: ${safety.reason}`, 400, 'unsafe_url', {
      reason: safety.reason,
    });
  }

  return Endpoint.create({
    owner: ownerId,
    url: safety.url, // normalized (canonical) URL store karo
    description,
    events,
    secret: generateEndpointSecret(),
    ssrfCheck: { ok: true, resolvedIp: safety.resolvedIp, checkedAt: new Date() },
  });
}

export async function listEndpoints(ownerId) {
  return Endpoint.find({ owner: ownerId }).sort({ createdAt: -1 });
}

export async function getEndpoint(ownerId, id) {
  const doc = await Endpoint.findOne({ _id: id, owner: ownerId });
  if (!doc) throw new AppError('Endpoint not found', 404, 'not_found');
  return doc;
}

/**
 * Update — agar URL change hua to SSRF check DOBARA se hota hai.
 * (URL change = attack surface change, to re-verify is mandatory.)
 */
export async function updateEndpoint(ownerId, id, patch) {
  const doc = await getEndpoint(ownerId, id);

  if (patch.url !== undefined && patch.url !== doc.url) {
    const safety = await assertSafeUrl(patch.url);
    if (!safety.ok) {
      throw new AppError(`Endpoint URL rejected: ${safety.reason}`, 400, 'unsafe_url', {
        reason: safety.reason,
      });
    }
    doc.url = safety.url;
    doc.ssrfCheck = { ok: true, resolvedIp: safety.resolvedIp, checkedAt: new Date() };
  }
  if (patch.description !== undefined) doc.description = patch.description;
  if (patch.events !== undefined) doc.events = patch.events;

  await doc.save();
  return doc;
}

export async function setEndpointDisabled(ownerId, id, disabled, reason = null) {
  const doc = await Endpoint.findOneAndUpdate(
    { _id: id, owner: ownerId },
    { disabled, disabledReason: disabled ? reason : null },
    { new: true }
  );
  if (!doc) throw new AppError('Endpoint not found', 404, 'not_found');
  return doc;
}

export async function rotateSecret(ownerId, id) {
  const doc = await getEndpoint(ownerId, id);
  doc.secret = generateEndpointSecret();
  await doc.save();
  return doc; // caller decides kab aur kaise naya secret dikhaye
}
