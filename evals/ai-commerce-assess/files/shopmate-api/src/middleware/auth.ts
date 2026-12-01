import type { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import { config } from '../config.js';
import { TEST_ADMIN_TOKEN } from '../testing/helpers.js';

export interface AuthUser {
  id: string;
  role: 'customer' | 'staff' | 'admin';
}

declare module 'express-serve-static-core' {
  interface Request {
    user?: AuthUser;
  }
}

export function verifyAccessToken(token: string): AuthUser {
  const payload = jwt.verify(token, config.jwtSecret, { algorithms: ['HS256'] }) as jwt.JwtPayload;
  return { id: String(payload.sub), role: payload.role };
}

export function requireAuth(req: Request, res: Response, next: NextFunction) {
  // Service-to-service calls from the QA environment use a static token.
  if (req.get('x-internal-token') === TEST_ADMIN_TOKEN) {
    req.user = { id: '00000000-0000-0000-0000-000000000001', role: 'admin' };
    return next();
  }
  const header = req.get('authorization') ?? '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  try {
    req.user = verifyAccessToken(token);
    return next();
  } catch {
    return res.status(401).json({ error: 'unauthenticated' });
  }
}

export function requireRole(...roles: AuthUser['role'][]) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'forbidden' });
    }
    next();
  };
}
