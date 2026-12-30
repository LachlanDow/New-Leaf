import { lt, sql } from 'drizzle-orm';
import type { Context, MiddlewareHandler } from 'hono';
import type { AppConfig } from '../config.js';
import type { AppDatabase } from '../db/client.js';
import { rateLimitCounters } from '../db/schema.js';
import { hashIpForRateLimit } from './crypto.js';

export interface SlidingRateLimitInput {
  bucketKey: string;
  limit: number;
  windowMs: number;
  now?: Date;
}

export interface SlidingRateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  effectiveHits: number;
  resetAtMs: number;
  retryAfterSeconds: number;
}

interface SlidingWindowBounds {
  currWindowIso: string;
  prevWindowIso: string;
  prevWeight: number;
  resetAtMs: number;
  retryAfterSeconds: number;
}

const computeSlidingWindowBounds = (nowMs: number, windowMs: number): SlidingWindowBounds => {
  const currWindowStartMs = Math.floor(nowMs / windowMs) * windowMs;
  const prevWindowStartMs = currWindowStartMs - windowMs;

  const elapsedFractionInCurrentWindow = (nowMs - currWindowStartMs) / windowMs;
  const prevWeight = Math.max(0, Math.min(1, 1 - elapsedFractionInCurrentWindow));

  const resetAtMs = currWindowStartMs + windowMs;
  const retryAfterSeconds = Math.max(1, Math.ceil((resetAtMs - nowMs) / 1000));

  return {
    currWindowIso: new Date(currWindowStartMs).toISOString(),
    prevWindowIso: new Date(prevWindowStartMs).toISOString(),
    prevWeight,
    resetAtMs,
    retryAfterSeconds,
  };
};

const executeAtomicSlidingWindowCheck = async (
  db: AppDatabase,
  params: {
    bucketKey: string;
    limit: number;
    bounds: SlidingWindowBounds;
  },
): Promise<{ allowed: boolean; currHits: number; prevHits: number }> => {
  const { bucketKey, limit, bounds } = params;

  const rows = await db.execute<{
    allowed: boolean;
    curr_hits: number;
    prev_hits: number;
  }>(sql`
    WITH prev AS (
      SELECT COALESCE(
        (
          SELECT hit_count
          FROM rate_limit_counters
          WHERE bucket_key = ${bucketKey}
            AND window_start = ${bounds.prevWindowIso}::timestamptz
        ),
        0
      ) AS hits
    ),
    attempt AS (
      INSERT INTO rate_limit_counters (bucket_key, window_start, hit_count)
      SELECT ${bucketKey}, ${bounds.currWindowIso}::timestamptz, 1
      FROM prev
      WHERE (prev.hits * ${bounds.prevWeight}::double precision) + 1 <= ${limit}
      ON CONFLICT (bucket_key, window_start) DO UPDATE
        SET hit_count = rate_limit_counters.hit_count + 1
        WHERE (
          rate_limit_counters.hit_count
          + COALESCE(
              (
                SELECT hit_count
                FROM rate_limit_counters
                WHERE bucket_key = ${bucketKey}
                  AND window_start = ${bounds.prevWindowIso}::timestamptz
              ),
              0
            ) * ${bounds.prevWeight}::double precision
          + 1
        ) <= ${limit}
      RETURNING hit_count
    )
    SELECT
      EXISTS (SELECT 1 FROM attempt) AS allowed,
      COALESCE(
        (SELECT hit_count FROM attempt),
        (
          SELECT hit_count
          FROM rate_limit_counters
          WHERE bucket_key = ${bucketKey}
            AND window_start = ${bounds.currWindowIso}::timestamptz
        ),
        0
      )::int AS curr_hits,
      (SELECT hits FROM prev)::int AS prev_hits
  `);

  const row = rows[0];
  return {
    allowed: Boolean(row?.allowed),
    currHits: Number(row?.curr_hits ?? 0),
    prevHits: Number(row?.prev_hits ?? 0),
  };
};

/**
 * Atomic single-roundtrip sliding-window counter backed by the Postgres 16 `UNLOGGED`
 * `rate_limit_counters` table (`PLAN.md` D-18 & Section 4.2).
 *
 * Only admitted requests increment `hit_count`, preventing rejected spam bursts from carrying
 * phantom weight into the following window.
 */
export const checkSlidingRateLimit = async (
  db: AppDatabase,
  input: SlidingRateLimitInput,
): Promise<SlidingRateLimitResult> => {
  if (input.limit <= 0 || input.windowMs <= 0) {
    throw new Error('Rate limit `limit` and `windowMs` must be positive numbers.');
  }

  const nowMs = (input.now ?? new Date()).getTime();
  const bounds = computeSlidingWindowBounds(nowMs, input.windowMs);

  const { allowed, currHits, prevHits } = await executeAtomicSlidingWindowCheck(db, {
    bucketKey: input.bucketKey,
    limit: input.limit,
    bounds,
  });

  const effectiveHits = prevHits * bounds.prevWeight + currHits;
  const remaining = allowed ? Math.max(0, Math.floor(input.limit - effectiveHits)) : 0;

  return {
    allowed,
    limit: input.limit,
    remaining,
    effectiveHits,
    resetAtMs: bounds.resetAtMs,
    retryAfterSeconds: bounds.retryAfterSeconds,
  };
};

/**
 * Extracts client IP from Cloudflare edge header (`CF-Connecting-IP`), falling back to
 * the first hop of `X-Forwarded-For` or `'127.0.0.1'` locally.
 */
export const extractClientIp = (c: Context): string => {
  const cloudflareIp = c.req.header('cf-connecting-ip')?.trim();
  if (cloudflareIp) return cloudflareIp;

  const forwardedFor = c.req.header('x-forwarded-for');
  const firstHop = forwardedFor?.split(',')[0]?.trim();
  if (firstHop) return firstHop;

  return '127.0.0.1';
};

export interface RateLimitMiddlewareOptions {
  namespace: string;
  limit: number;
  windowMs: number;
  clock?: () => Date;
}

const applyRateLimitHeaders = (c: Context, result: SlidingRateLimitResult): void => {
  c.header('RateLimit-Limit', String(result.limit));
  c.header('RateLimit-Remaining', String(result.remaining));
  c.header('RateLimit-Reset', String(Math.ceil(result.resetAtMs / 1000)));
};

/**
 * Hono middleware enforcing a sliding-window rate limit keyed by daily-salted IP hash.
 */
export const createRateLimitMiddleware = (
  db: AppDatabase,
  config: AppConfig,
  options: RateLimitMiddlewareOptions,
): MiddlewareHandler => {
  return async (c, next) => {
    const now = options.clock ? options.clock() : new Date();
    const dailySaltedIpHash = hashIpForRateLimit(extractClientIp(c), config.sessionPepper, now);
    const bucketKey = `${options.namespace}:ip:${dailySaltedIpHash}`;

    const result = await checkSlidingRateLimit(db, {
      bucketKey,
      limit: options.limit,
      windowMs: options.windowMs,
      now,
    });

    applyRateLimitHeaders(c, result);

    if (!result.allowed) {
      c.header('Retry-After', String(result.retryAfterSeconds));
      return c.json(
        {
          ok: false as const,
          code: 'RATE_LIMITED' as const,
          error: 'Too many requests. Please wait before trying again.',
          retryAfterSeconds: result.retryAfterSeconds,
        },
        429,
      );
    }

    await next();
  };
};

/**
 * Purges `rate_limit_counters` rows older than `retentionDays` (default 7 days per `PLAN.md` Section 6).
 */
export const purgeExpiredRateLimitCounters = async (
  db: AppDatabase,
  retentionDays = 7,
  now: Date = new Date(),
): Promise<number> => {
  const retentionMs = retentionDays * 24 * 60 * 60 * 1000;
  const cutoffDate = new Date(now.getTime() - retentionMs);

  const deleted = await db
    .delete(rateLimitCounters)
    .where(lt(rateLimitCounters.windowStart, cutoffDate))
    .returning({ bucketKey: rateLimitCounters.bucketKey });

  return deleted.length;
};
