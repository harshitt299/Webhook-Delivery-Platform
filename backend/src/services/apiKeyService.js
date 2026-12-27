import { ApiKey } from '../models/ApiKey.js';
import { generateApiKey, hashToken, tokenPrefix } from '../utils/keys.js';

/**
 * Create a new API key.
 * Raw key return hoti hai SIRF is call me — uske baad sirf hash exist karta hai.
 * Isliye frontend ko onboarding flow me isko "copy now, we won't show it again"
 * banner dikhana chahiye.
 */
export async function createApiKey(name) {
  const raw = generateApiKey();
  const doc = await ApiKey.create({
    name,
    keyHash: hashToken(raw),
    prefix: tokenPrefix(raw),
  });
  return { apiKey: doc, rawKey: raw };
}

export async function listApiKeys() {
  // keyHash kabhi list me nahi — sirf display fields
  return ApiKey.find({}, 'name prefix disabled lastUsedAt createdAt').sort({ createdAt: -1 });
}

export async function revokeApiKey(id) {
  // Hard delete nahi: purani keys se banaye gaye endpoints/audit trail intact rehte hain.
  // Disable karke auth layer par hi reject ho jayega.
  return ApiKey.findByIdAndUpdate(id, { disabled: true }, { new: true });
}

export async function touchLastUsed(apiKeyId) {
  // fire-and-forget: auth path ko slow nahi karna
  ApiKey.updateOne({ _id: apiKeyId }, { $set: { lastUsedAt: new Date() } }).exec();
}
