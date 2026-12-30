import { z } from 'zod';
import { Request, Response, NextFunction } from 'express';

export const validate = (schema: z.ZodObject<any>) => (
  req: Request,
  res: Response,
  next: NextFunction
) => {

  const validation = schema.safeParse(req.body);

  if (!validation.success) {
    return res.status(400).json({
      message: 'Validation failed',
      errors: validation.error.issues.map(issue => ({ field: issue.path[0], message: 'Invalid field' }))
    });
  }

  req.body = validation.data

  next();
};
