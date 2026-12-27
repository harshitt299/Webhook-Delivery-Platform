import express from 'express';
import { logger } from './utils/logger.js';
import { errorHandler, notFound } from './middleware/error.js';
import keysRouter from './routes/keys.js';
import endpointsRouter from './routes/endpoints.js';

export function createApp() {
  const app = express();

  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));

  // request logging (method, path, status, duration)
  app.use((req, res, next) => {
    const start = process.hrtime.bigint();
    req.log = logger;
    res.on('finish', () => {
      const durationMs = Number(process.hrtime.bigint() - start) / 1e6;
      logger.info(
        { method: req.method, path: req.path, status: res.statusCode, durationMs: +durationMs.toFixed(2) },
        'request'
      );
    });
    next();
  });

  app.get('/healthz', (req, res) => res.json({ ok: true }));

  app.use('/v1/auth/keys', keysRouter);
  app.use('/v1/endpoints', endpointsRouter);

  app.use(notFound);
  app.use(errorHandler);

  return app;
}
