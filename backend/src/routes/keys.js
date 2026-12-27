import { Router } from 'express';
import { z } from 'zod';
import { validate } from '../middleware/validate.js';
import { AppError } from '../middleware/error.js';
import { authenticate } from '../middleware/authenticate.js';
import * as apiKeyService from '../services/apiKeyService.js';

const router = Router();

const createSchema = z.object({
  name: z.string().trim().min(1).max(100),
});

/**
 * POST /v1/auth/keys
 * Create a key. Raw key sirf IS response me aati hai.
 */
router.post('/', validate(createSchema), async (req, res, next) => {
  try {
    const { apiKey, rawKey } = await apiKeyService.createApiKey(req.body.name);
    res.status(201).json({
      id: apiKey._id,
      name: apiKey.name,
      prefix: apiKey.prefix,
      key: rawKey, // <-- show once
      createdAt: apiKey.createdAt,
    });
  } catch (err) {
    next(err);
  }
});

// Sabhi key routes must be authenticated — list bhi.
router.use(authenticate);

router.get('/', async (req, res, next) => {
  try {
    const keys = await apiKeyService.listApiKeys();
    res.json({ data: keys });
  } catch (err) {
    next(err);
  }
});

router.delete('/:id', async (req, res, next) => {
  try {
    const doc = await apiKeyService.revokeApiKey(req.params.id);
    if (!doc) throw new AppError('API key not found', 404, 'not_found');
    res.json({ id: doc._id, disabled: true });
  } catch (err) {
    next(err);
  }
});

export default router;
