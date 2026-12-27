import { Router } from 'express';
import { z } from 'zod';
import { validate } from '../middleware/validate.js';
import { authenticate } from '../middleware/authenticate.js';
import * as endpointService from '../services/endpointService.js';

const router = Router();

// Sabhi endpoint routes apne API key ke through — har doc `owner` se filter hoga.
router.use(authenticate);

const createSchema = z.object({
  url: z.string().min(1).max(2000),
  description: z.string().max(500).optional().default(''),
  events: z.array(z.string().min(1).max(100)).min(1).optional().default(['*']),
});

const updateSchema = z.object({
  url: z.string().min(1).max(2000).optional(),
  description: z.string().max(500).optional(),
  events: z.array(z.string().min(1).max(100)).min(1).optional(),
});

// Secret ko response me kabhi raw mat bhejo — sirf mask.
function maskSecret(secret) {
  return `${secret.slice(0, 12)}...${secret.slice(-4)}`;
}

function present(doc) {
  return {
    id: doc._id,
    url: doc.url,
    description: doc.description,
    events: doc.events,
    disabled: doc.disabled,
    disabledReason: doc.disabledReason,
    secretMasked: maskSecret(doc.secret),
    ssrfCheck: doc.ssrfCheck,
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt,
  };
}

router.post('/', validate(createSchema), async (req, res, next) => {
  try {
    const doc = await endpointService.createEndpoint(req.me._id, req.body);
    res.status(201).json({
      ...present(doc),
      secret: doc.secret, // secret sirf creation + rotation par full aata hai
    });
  } catch (err) {
    next(err);
  }
});

router.get('/', async (req, res, next) => {
  try {
    const docs = await endpointService.listEndpoints(req.me._id);
    res.json({ data: docs.map(present) });
  } catch (err) {
    next(err);
  }
});

router.get('/:id', async (req, res, next) => {
  try {
    const doc = await endpointService.getEndpoint(req.me._id, req.params.id);
    res.json(present(doc));
  } catch (err) {
    next(err);
  }
});

router.patch('/:id', validate(updateSchema), async (req, res, next) => {
  try {
    const doc = await endpointService.updateEndpoint(req.me._id, req.params.id, req.body);
    res.json(present(doc));
  } catch (err) {
    next(err);
  }
});

router.post('/:id/disable', async (req, res, next) => {
  try {
    const doc = await endpointService.setEndpointDisabled(req.me._id, req.params.id, true, 'manual');
    res.json(present(doc));
  } catch (err) {
    next(err);
  }
});

router.post('/:id/enable', async (req, res, next) => {
  try {
    const doc = await endpointService.setEndpointDisabled(req.me._id, req.params.id, false);
    res.json(present(doc));
  } catch (err) {
    next(err);
  }
});

router.post('/:id/rotate-secret', async (req, res, next) => {
  try {
    const doc = await endpointService.rotateSecret(req.me._id, req.params.id);
    res.json({ id: doc._id, secret: doc.secret });
  } catch (err) {
    next(err);
  }
});

export default router;
