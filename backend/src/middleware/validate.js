import { AppError } from './error.js';

/**
 * zod schema se request body/query/params validate karne ka tiny wrapper.
 * Usage: router.post('/', validate(schema), handler)
 * Validation failure -> 400 with field-level details (frontend ke liye useful).
 */
export function validate(schema, source = 'body') {
  return (req, res, next) => {
    const result = schema.safeParse(req[source]);
    if (!result.success) {
      return next(
        new AppError('Validation failed', 400, 'validation_error', {
          formErrors: result.error.flatten().formErrors,
          fieldErrors: result.error.flatten().fieldErrors,
        })
      );
    }
    // parsed data ko wapas inject kar dete hain (coercion/trim ke saath)
    req[source] = result.data;
    next();
  };
}
