import { ApiKey } from '../models/ApiKey.js';
import { hashToken } from '../utils/keys.js';
import { AppError } from './error.js';

/**
 * Bearer token auth.
 * Flow:
 *   "Authorization: Bearer wk_live_xxx"
 *     -> sha256(xxx) nikalo
 *     -> DB me keyHash se dhoondo (constant-ish lookup, prefix index nahi chahiye)
 *     -> disabled check
 *     -> req.me = apiKey doc (aage sab routes isi ke owner se filter honge)
 *
 * Security note: raw key kabhi DB me nahi jaati, isliye DB leak bhi
 * attacker ko valid key nahi deta.
 */
export async function authenticate(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const [scheme, token] = header.split(' ');

    if (scheme !== 'Bearer' || !token) {
      throw new AppError('Missing or malformed Authorization header', 401, 'unauthorized');
    }

    const keyHash = hashToken(token);
    const apiKey = await ApiKey.findOne({ keyHash });

    if (!apiKey) {
      throw new AppError('Invalid API key', 401, 'unauthorized');
    }
    if (apiKey.disabled) {
      throw new AppError('API key is disabled', 403, 'key_disabled');
    }

    req.me = apiKey;
    next();
  } catch (err) {
    next(err);
  }
}
