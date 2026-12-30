import { and, eq, gt, isNull, lt } from 'drizzle-orm';
import type { Context, MiddlewareHandler } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import type { AppConfig } from '../config.js';
import type { AppDatabase } from '../db/client.js';
import { sessions, users } from '../db/schema.js';
import {
  encodeCsrfToken,
  generateOpaqueToken,
  hashSessionToken,
  verifyCsrfToken,
} from '../security/crypto.js';

/**
 * RFC 6265bis `__Host-` cookie prefix invariant:
 * Must use `Secure`, `Path=/`, and NO `Domain` attribute so subdomain cookie-tossing is impossible.
 */
export const SESSION_COOKIE_NAME = '__Host-session';
export const CSRF_HEADER_NAME = 'X-CSRF-Token';
export const SESSION_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days
export const SESSION_TTL_MS = SESSION_TTL_SECONDS * 1000;
const SESSION_TOUCH_INTERVAL_MS = 5 * 60 * 1000; // 5 minutes

export interface AuthenticatedUserView {
  id: string;
  handle: string;
  displayName: string;
  bio: string;
  avatarStyle: number;
  avatarSeed: string;
  isPrivate: boolean;
  role: 'user' | 'moderator' | 'admin';
  trustTier: number;
  followerCount: number;
  followingCount: number;
  jurisdictionTier: '13_plus' | '16_plus';
  createdAt: string;
}

export interface ActiveAuthContext {
  user: AuthenticatedUserView;
  sessionTokenHash: Buffer;
  csrfSecret: Buffer;
  csrfToken: string;
  expiresAt: Date;
}

export interface CreatedSessionResult {
  rawSessionToken: string;
  csrfToken: string;
  expiresAt: Date;
}

const sanitizeUserAgentShort = (rawUserAgent: string | undefined): string | null => {
  if (!rawUserAgent) return null;

  const asciiPrintableOnly = rawUserAgent.replace(/[^\x20-\x7E]/g, '').trim();
  if (asciiPrintableOnly.length === 0) return null;

  return asciiPrintableOnly.slice(0, 120);
};

const isSafeHttpMethod = (method: string): boolean => {
  const upperMethod = method.toUpperCase();
  return upperMethod === 'GET' || upperMethod === 'HEAD' || upperMethod === 'OPTIONS';
};

export const toAuthenticatedUserView = (row: typeof users.$inferSelect): AuthenticatedUserView => ({
  id: row.id,
  handle: row.handle,
  displayName: row.displayName,
  bio: row.bio,
  avatarStyle: row.avatarStyle,
  avatarSeed: row.avatarSeed,
  isPrivate: row.isPrivate,
  role: row.role,
  trustTier: row.trustTier,
  followerCount: row.followerCount,
  followingCount: row.followingCount,
  jurisdictionTier: row.jurisdictionTier,
  createdAt: row.createdAt.toISOString(),
});

/**
 * Issues a new 256-bit opaque session stored as an HMAC-SHA256 hash in `sessions`
 * alongside a dedicated 256-bit per-session CSRF secret.
 */
export const createOpaqueSession = async (
  db: AppDatabase,
  config: AppConfig,
  input: {
    userId: string;
    userAgent?: string | undefined;
    now?: Date | undefined;
  },
): Promise<CreatedSessionResult> => {
  const now = input.now ?? new Date();
  const expiresAt = new Date(now.getTime() + SESSION_TTL_MS);

  const { rawToken } = generateOpaqueToken(32);
  const tokenHash = hashSessionToken(rawToken, config.sessionPepper);
  if (!tokenHash) {
    throw new Error('Failed to derive session token hash.');
  }

  const { rawBytes: csrfSecret } = generateOpaqueToken(32);

  await db.insert(sessions).values({
    tokenHash,
    userId: input.userId,
    csrfSecret,
    userAgentShort: sanitizeUserAgentShort(input.userAgent),
    expiresAt,
    lastActiveAt: now,
    createdAt: now,
  });

  return {
    rawSessionToken: rawToken,
    csrfToken: encodeCsrfToken(csrfSecret),
    expiresAt,
  };
};

/**
 * Writes the `__Host-session` cookie with `HttpOnly; Secure; SameSite=Lax; Path=/` (and no `Domain`).
 */
export const setOpaqueSessionCookie = (c: Context, rawSessionToken: string): void => {
  setCookie(c, SESSION_COOKIE_NAME, rawSessionToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'Lax',
    path: '/',
    maxAge: SESSION_TTL_SECONDS,
  });
};

/**
 * Clears the `__Host-session` cookie cleanly.
 */
export const clearOpaqueSessionCookie = (c: Context): void => {
  deleteCookie(c, SESSION_COOKIE_NAME, {
    httpOnly: true,
    secure: true,
    sameSite: 'Lax',
    path: '/',
  });
};

const shouldRefreshLastActiveTimestamp = (lastActiveAt: Date, now: Date): boolean =>
  now.getTime() - lastActiveAt.getTime() >= SESSION_TOUCH_INTERVAL_MS;

/**
 * Resolves an active session & user from a `__Host-session` cookie value.
 * Rejects expired sessions, deleted users, and suspended users.
 */
export const resolveOpaqueSession = async (
  db: AppDatabase,
  config: AppConfig,
  rawCookieValue: string | undefined,
  now: Date = new Date(),
): Promise<ActiveAuthContext | null> => {
  if (!rawCookieValue) return null;

  const tokenHash = hashSessionToken(rawCookieValue, config.sessionPepper);
  if (!tokenHash) return null;

  const rows = await db
    .select({ session: sessions, user: users })
    .from(sessions)
    .innerJoin(users, eq(sessions.userId, users.id))
    .where(
      and(
        eq(sessions.tokenHash, tokenHash),
        gt(sessions.expiresAt, now),
        isNull(users.deletedAt),
        isNull(users.suspendedAt),
      ),
    )
    .limit(1);

  const match = rows[0];
  if (!match) return null;

  if (shouldRefreshLastActiveTimestamp(match.session.lastActiveAt, now)) {
    await db.update(sessions).set({ lastActiveAt: now }).where(eq(sessions.tokenHash, tokenHash));
  }

  return {
    user: toAuthenticatedUserView(match.user),
    sessionTokenHash: match.session.tokenHash,
    csrfSecret: match.session.csrfSecret,
    csrfToken: encodeCsrfToken(match.session.csrfSecret),
    expiresAt: match.session.expiresAt,
  };
};

/**
 * Revokes a single session by raw cookie token.
 */
export const revokeOpaqueSessionByCookie = async (
  db: AppDatabase,
  config: AppConfig,
  rawCookieValue: string | undefined,
): Promise<boolean> => {
  if (!rawCookieValue) return false;

  const tokenHash = hashSessionToken(rawCookieValue, config.sessionPepper);
  if (!tokenHash) return false;

  const deleted = await db
    .delete(sessions)
    .where(eq(sessions.tokenHash, tokenHash))
    .returning({ userId: sessions.userId });

  return deleted.length > 0;
};

/**
 * Revokes all sessions belonging to a user (e.g. "Sign out everywhere" or account suspension).
 */
export const revokeAllUserSessions = async (db: AppDatabase, userId: string): Promise<number> => {
  const deleted = await db
    .delete(sessions)
    .where(eq(sessions.userId, userId))
    .returning({ userId: sessions.userId });

  return deleted.length;
};

/**
 * Purges expired sessions from Postgres.
 */
export const purgeExpiredSessions = async (
  db: AppDatabase,
  now: Date = new Date(),
): Promise<number> => {
  const deleted = await db
    .delete(sessions)
    .where(lt(sessions.expiresAt, now))
    .returning({ userId: sessions.userId });

  return deleted.length;
};

/**
 * Defense-in-depth `Origin` + `Sec-Fetch-Site` middleware for all state-changing requests.
 */
export const createOriginGuardMiddleware = (
  config: AppConfig,
  options: { requireOriginOnAllMutations?: boolean } = {},
): MiddlewareHandler => {
  const allowedOrigins = new Set(config.allowedOrigins);

  return async (c, next) => {
    if (isSafeHttpMethod(c.req.method)) {
      await next();
      return;
    }

    const secFetchSite = c.req.header('sec-fetch-site')?.trim().toLowerCase();
    if (secFetchSite === 'cross-site') {
      return c.json(
        {
          ok: false as const,
          code: 'CROSS_SITE_FORBIDDEN' as const,
          error: 'Cross-site state-changing requests are forbidden.',
        },
        403,
      );
    }

    const origin = c.req.header('origin')?.trim();
    const hasSessionCookie = Boolean(getCookie(c, SESSION_COOKIE_NAME));
    const isAuthRoute = c.req.path.startsWith('/api/v1/auth/');
    const originIsRequired =
      Boolean(options.requireOriginOnAllMutations) || hasSessionCookie || isAuthRoute;

    if (!origin) {
      if (originIsRequired) {
        return c.json(
          {
            ok: false as const,
            code: 'ORIGIN_REQUIRED' as const,
            error: 'Origin header is required for state-changing requests.',
          },
          403,
        );
      }
      await next();
      return;
    }

    if (!allowedOrigins.has(origin)) {
      return c.json(
        {
          ok: false as const,
          code: 'INVALID_ORIGIN' as const,
          error: 'Request Origin is not permitted.',
        },
        403,
      );
    }

    await next();
  };
};

export type AuthVariables = {
  auth: ActiveAuthContext | null;
};

/**
 * Loads `c.get('auth')` whenever a valid `__Host-session` cookie is present.
 */
export const createSessionMiddleware = (
  db: AppDatabase,
  config: AppConfig,
  clock?: () => Date,
): MiddlewareHandler<{ Variables: AuthVariables }> => {
  return async (c, next) => {
    const rawCookie = getCookie(c, SESSION_COOKIE_NAME);
    if (!rawCookie) {
      c.set('auth', null);
      await next();
      return;
    }

    const now = clock ? clock() : new Date();
    const activeAuth = await resolveOpaqueSession(db, config, rawCookie, now);
    c.set('auth', activeAuth);
    await next();
  };
};

/**
 * Requires an active authenticated session AND enforces constant-time `X-CSRF-Token`
 * verification on all state-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`).
 */
export const createRequireAuthMiddleware = (): MiddlewareHandler<{
  Variables: { auth: ActiveAuthContext };
}> => {
  return async (c, next) => {
    const auth = c.get('auth') as ActiveAuthContext | null | undefined;
    if (!auth) {
      return c.json(
        {
          ok: false as const,
          code: 'UNAUTHENTICATED' as const,
          error: 'Authentication required.',
        },
        401,
      );
    }

    if (!isSafeHttpMethod(c.req.method)) {
      const providedCsrfToken = c.req.header(CSRF_HEADER_NAME);
      if (!verifyCsrfToken(providedCsrfToken, auth.csrfSecret)) {
        return c.json(
          {
            ok: false as const,
            code: 'CSRF_TOKEN_INVALID' as const,
            error: 'Missing or invalid X-CSRF-Token header.',
          },
          403,
        );
      }
    }

    await next();
  };
};
