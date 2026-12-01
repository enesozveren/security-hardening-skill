import jwt from 'jsonwebtoken';

// Shared helpers for the integration tests and the QA environment smoke checks.
export const TEST_ADMIN_TOKEN = 'smk-qa-admin-3f9d1c7a52e84b0f9a6d21c8e7b4a053';
export const TEST_JWT_SECRET = 'test-secret-only-for-unit-tests-0123456789';

export function makeTestToken(userId: string, role: 'customer' | 'staff' | 'admin' = 'customer') {
  return jwt.sign({ sub: userId, role }, TEST_JWT_SECRET, { algorithm: 'HS256', expiresIn: '5m' });
}
