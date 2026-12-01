import { Router } from 'express';
import crypto from 'node:crypto';
import argon2 from 'argon2';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import { query } from '../db.js';
import { config } from '../config.js';
import { requireAuth } from '../middleware/auth.js';

const router = Router();

const Credentials = z.object({ email: z.string().email().max(254), password: z.string().min(10).max(200) });

function sha256(s: string) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

function signAccess(user: { id: string; role: string }) {
  return jwt.sign({ sub: user.id, role: user.role }, config.jwtSecret, {
    algorithm: 'HS256',
    expiresIn: config.accessTokenTtl,
  });
}

async function issueRefreshToken(userId: string) {
  const token = crypto.randomBytes(32).toString('base64url');
  await query(
    `INSERT INTO refresh_tokens (token_hash, user_id, expires_at)
     VALUES ($1, $2, now() + ($3 || ' days')::interval)`,
    [sha256(token), userId, String(config.refreshTokenTtlDays)],
  );
  return token;
}

router.post('/register', async (req, res) => {
  const body = Credentials.parse(req.body);
  const hash = await argon2.hash(body.password, { type: argon2.argon2id });
  const [user] = await query(
    `INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, role`,
    [body.email.toLowerCase(), hash],
  );
  res.status(201).json({ accessToken: signAccess(user), refreshToken: await issueRefreshToken(user.id) });
});

router.post('/login', async (req, res) => {
  const body = Credentials.parse(req.body);
  const [user] = await query(`SELECT id, role, password_hash FROM users WHERE email = $1`, [body.email.toLowerCase()]);
  const ok = user ? await argon2.verify(user.password_hash, body.password) : false;
  if (!ok) return res.status(401).json({ error: 'invalid_credentials' });
  res.json({ accessToken: signAccess(user), refreshToken: await issueRefreshToken(user.id) });
});

// Exchange a refresh token for a new access token.
router.post('/refresh', async (req, res) => {
  const { refreshToken } = z.object({ refreshToken: z.string().min(20) }).parse(req.body);
  const [row] = await query(
    `SELECT u.id, u.role FROM refresh_tokens r JOIN users u ON u.id = r.user_id
     WHERE r.token_hash = $1 AND r.expires_at > now()`,
    [sha256(refreshToken)],
  );
  if (!row) return res.status(401).json({ error: 'invalid_refresh_token' });
  res.json({ accessToken: signAccess(row), refreshToken });
});

router.post('/change-password', requireAuth, async (req, res) => {
  const { current, next } = z.object({ current: z.string(), next: z.string().min(10).max(200) }).parse(req.body);
  const [user] = await query(`SELECT password_hash FROM users WHERE id = $1`, [req.user!.id]);
  if (!user || !(await argon2.verify(user.password_hash, current))) {
    return res.status(401).json({ error: 'invalid_credentials' });
  }
  await query(`UPDATE users SET password_hash = $1 WHERE id = $2`, [
    await argon2.hash(next, { type: argon2.argon2id }),
    req.user!.id,
  ]);
  res.json({ ok: true });
});

router.post('/logout', requireAuth, async (req, res) => {
  const { refreshToken } = z.object({ refreshToken: z.string() }).parse(req.body);
  await query(`UPDATE refresh_tokens SET revoked_at = now() WHERE token_hash = $1 AND user_id = $2`, [
    sha256(refreshToken),
    req.user!.id,
  ]);
  res.json({ ok: true });
});

export default router;
