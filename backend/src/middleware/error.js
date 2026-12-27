export class AppError extends Error {
  constructor(message, statusCode = 500, code = 'internal_error', details = undefined) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
    this.details = details;
    this.isOperational = true;
  }
}

export function notFound(req, res, next) {
  next(new AppError(`Route not found: ${req.method} ${req.path}`, 404, 'not_found'));
}

// Centralized error handler — har error ek consistent JSON shape me jayega.
export function errorHandler(err, req, res, next) {
  const status = err.statusCode || 500;
  const body = {
    error: {
      code: err.code || 'internal_error',
      message: err.isOperational ? err.message : 'Internal server error',
    },
  };
  if (err.details) body.error.details = err.details;

  if (status >= 500) {
    // log stack only for unexpected errors
    req.log?.error({ err }, 'unhandled error');
  }
  res.status(status).json(body);
}
