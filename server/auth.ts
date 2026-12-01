import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import type { VaultStore } from './vaultStore.ts';

const EPHEMERAL_SESSION_SECRET = crypto.randomBytes(32);

function getSessionSecret(): Buffer {
  const envSecret = process.env.VAULT_SESSION_SECRET?.trim();
  if (envSecret && envSecret.length >= 32) {
    return crypto.createHash('sha256').update(envSecret, 'utf8').digest();
  }
  return EPHEMERAL_SESSION_SECRET;
}

export interface AdminTokenPayload {
  sub: 'master-admin';
  iat: number;
  exp: number;
  jti: string;
}

export function issueAdminToken(ttlMinutes: number): {
  token: string;
  expiresAt: string;
  jti: string;
  exp: number;
} {
  const nowSec = Math.floor(Date.now() / 1000);
  const expSec = nowSec + Math.max(5, ttlMinutes) * 60;
  const jti = crypto.randomBytes(12).toString('hex');
  const payload: AdminTokenPayload = {
    sub: 'master-admin',
    iat: nowSec,
    exp: expSec,
    jti,
  };
  const encodedPayload = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(encodedPayload)
    .digest('base64url');
  return {
    token: `${encodedPayload}.${sig}`,
    expiresAt: new Date(expSec * 1000).toISOString(),
    jti,
    exp: expSec,
  };
}

const REVOKED_ADMIN_TOKENS = new Set<string>();
const SESSION_WRAP_SECRETS = new Map<string, { secret: string; exp: number }>();

export function registerSessionWrapSecret(jti: string, secret: string, expSec: number): void {
  const nowSec = Math.floor(Date.now() / 1000);
  for (const [key, entry] of SESSION_WRAP_SECRETS.entries()) {
    if (entry.exp <= nowSec) {
      SESSION_WRAP_SECRETS.delete(key);
    }
  }
  if (jti && secret) {
    SESSION_WRAP_SECRETS.set(jti, { secret, exp: expSec });
  }
}

export function getSessionWrapSecret(jti: string): string | undefined {
  const entry = SESSION_WRAP_SECRETS.get(jti);
  if (!entry) return undefined;
  if (Math.floor(Date.now() / 1000) >= entry.exp) {
    SESSION_WRAP_SECRETS.delete(jti);
    return undefined;
  }
  return entry.secret;
}

export function revokeAdminToken(token: string): void {
  const parsed = verifyAdminToken(token);
  if (parsed) {
    REVOKED_ADMIN_TOKENS.add(parsed.jti);
    SESSION_WRAP_SECRETS.delete(parsed.jti);
  }
}

export function verifyAdminToken(token: string): AdminTokenPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encodedPayload, providedSig] = parts;
  if (!encodedPayload || !providedSig) return null;
  const expectedSig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(encodedPayload)
    .digest('base64url');
  const a = Buffer.from(providedSig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }
  try {
    const payload = JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8')) as AdminTokenPayload;
    if (payload.sub !== 'master-admin' || typeof payload.exp !== 'number') return null;
    if (Math.floor(Date.now() / 1000) >= payload.exp) return null;
    if (REVOKED_ADMIN_TOKENS.has(payload.jti)) return null;
    return payload;
  } catch {
    return null;
  }
}

export interface AuthenticatedRequest extends Request {
  adminSession?: AdminTokenPayload;
}

export function requireMasterAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Master administrator authentication required' });
    return;
  }
  const token = authHeader.slice(7).trim();
  const verified = verifyAdminToken(token);
  if (!verified) {
    res.status(401).json({ error: 'Invalid or expired master administrator session' });
    return;
  }
  req.adminSession = verified;
  next();
}

// Sliding-window in-memory rate limiter for auth and unlock endpoints
export function createRateLimiter(options: { windowMs: number; maxRequests: number; store?: VaultStore }) {
  const hits = new Map<string, number[]>();

  return (req: Request, res: Response, next: NextFunction): void => {
    const key = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const cutoff = now - options.windowMs;
    const recent = (hits.get(key) || []).filter((ts) => ts > cutoff);
    if (recent.length >= options.maxRequests) {
      options.store?.addAuditLog('RATE_LIMIT_TRIGGERED', 'warning', `Rate limit exceeded from client ${key}`);
      res.status(429).json({
        error: 'Too many requests. Please wait briefly before trying again.',
        retryAfterSeconds: Math.ceil(options.windowMs / 1000),
      });
      return;
    }
    recent.push(now);
    hits.set(key, recent);
    next();
  };
}
