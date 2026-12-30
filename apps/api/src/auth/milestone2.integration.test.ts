import { generateUuidV7 } from '@newleaf/shared';
import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/server';
import { eq, sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../app.js';
import { type AppConfig, loadConfig } from '../config.js';
import { type AppDatabase, createDatabase } from '../db/client.js';
import { runMigrations } from '../db/migrate.js';
import {
  UNLOGGED_TABLE_NAMES,
  buildAccountVisibilitySql,
  emailOtps,
  follows,
  passkeyCredentials,
  posts,
  rateLimitCounters,
  sessions,
  userBlocks,
  users,
  webauthnChallenges,
} from '../db/schema.js';
import { computeEmailBlindIndex, decryptEmail } from '../security/crypto.js';
import { createModerationBlocklistService } from '../security/moderation-blocklist.js';
import { checkSlidingRateLimit, purgeExpiredRateLimitCounters } from '../security/rate-limiter.js';
import { type ConsoleEmailProvider, createConsoleEmailProvider } from './email-provider.js';
import { CSRF_HEADER_NAME, SESSION_COOKIE_NAME } from './session.js';
import type { TurnstileVerifier } from './turnstile.js';
import { createVirtualPasskeyAuthenticator } from './webauthn.test-helper.js';

const APP_ORIGIN = 'http://localhost:5173';

const extractSessionCookieHeader = (
  res: Response,
): {
  rawSetCookie: string;
  cookiePair: string;
} => {
  const setCookie = res.headers.get('set-cookie') ?? '';
  const match = setCookie.match(new RegExp(`(${SESSION_COOKIE_NAME}=[^;]+)`));
  if (!match || !match[1]) {
    throw new Error(`Expected ${SESSION_COOKIE_NAME} in Set-Cookie header, got: ${setCookie}`);
  }
  return {
    rawSetCookie: setCookie,
    cookiePair: match[1],
  };
};

describe('@newleaf/api — Milestone 2 Live Postgres 16 Integration Suite', () => {
  let db: AppDatabase;
  let config: AppConfig;
  let emailProvider: ConsoleEmailProvider;
  let allowTurnstile = true;
  let currentNow = new Date('2026-12-28T12:00:00.000Z');

  const turnstileVerifier: TurnstileVerifier = {
    verify: async ({ token }) => {
      if (!allowTurnstile || token === 'bad-turnstile-token') {
        return { success: false, errorCodes: ['invalid-input-response'] };
      }
      return { success: true, errorCodes: [] };
    },
  };

  beforeAll(async () => {
    config = loadConfig({
      NODE_ENV: 'test',
      APP_ORIGIN,
      API_ORIGIN: 'http://localhost:8787',
      SESSION_PEPPER: 'a1'.repeat(32),
      EMAIL_ENCRYPTION_KEY: 'b2'.repeat(32),
      EMAIL_BLIND_INDEX_KEY: 'c3'.repeat(32),
      OTP_PEPPER: 'd4'.repeat(32),
      WEBAUTHN_RP_ID: 'localhost',
      WEBAUTHN_RP_NAME: 'New Leaf Test',
      TURNSTILE_SECRET_KEY: '1x0000000000000000000000000000000AA',
      EMAIL_PROVIDER: 'console',
      MODERATION_BLOCKLIST_TERMS: 'envbannedword',
      MODERATION_RESERVED_HANDLES: 'founder_reserved',
      DISPOSABLE_EMAIL_DOMAINS: 'env-burner.invalid',
    });

    db = createDatabase({ maxConnections: 4 });
    await runMigrations(db);
  });

  beforeEach(async () => {
    allowTurnstile = true;
    currentNow = new Date('2026-12-28T12:00:00.000Z');
    emailProvider = createConsoleEmailProvider({ nodeEnv: 'test', silent: true });

    await db.execute(sql`
      TRUNCATE TABLE
        reports,
        push_subscriptions,
        notifications,
        seen_posts,
        likes,
        user_mutes,
        user_blocks,
        follows,
        posts,
        sessions,
        passkey_credentials,
        moderation_blocklists,
        users,
        email_otps,
        webauthn_challenges,
        rate_limit_counters
      RESTART IDENTITY CASCADE
    `);
  });

  afterAll(async () => {
    await db.$client.end();
  });

  const buildTestApp = () => {
    const moderationBlocklist = createModerationBlocklistService(db, config, {
      cacheTtlMs: 0,
    });
    const app = createApp({
      db,
      config,
      emailProvider,
      turnstileVerifier,
      moderationBlocklist,
      clock: () => currentNow,
    });
    return { app, moderationBlocklist };
  };

  it('verifies Postgres 16 LOGGED vs UNLOGGED persistence, extensions, constraints, and v2 privacy seams', async () => {
    // 1. Check extensions
    const extRows = await db.execute<{ extname: string }>(
      sql`SELECT extname FROM pg_extension WHERE extname IN ('pg_trgm', 'citext') ORDER BY extname`,
    );
    expect(extRows.map((r) => r.extname)).toEqual(['citext', 'pg_trgm']);

    // 2. Check relpersistence ('p' = LOGGED, 'u' = UNLOGGED) across all 16 schema tables
    const tableRows = await db.execute<{ relname: string; relpersistence: string }>(sql`
      SELECT c.relname, c.relpersistence
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public' AND c.relkind = 'r'
      ORDER BY c.relname
    `);

    const persistenceMap = new Map(tableRows.map((r) => [r.relname, r.relpersistence]));
    expect(persistenceMap.size).toBe(16);

    for (const unloggedName of UNLOGGED_TABLE_NAMES) {
      expect(persistenceMap.get(unloggedName)).toBe('u');
    }

    const expectedLoggedTables = [
      'users',
      'passkey_credentials',
      'sessions',
      'posts',
      'follows',
      'user_blocks',
      'user_mutes',
      'likes',
      'seen_posts',
      'notifications',
      'push_subscriptions',
      'reports',
      'moderation_blocklists',
    ];
    for (const loggedName of expectedLoggedTables) {
      expect(persistenceMap.get(loggedName)).toBe('p');
    }

    // 3. Verify v2 private-account SQL visibility seam (`users.is_private` + `follows.status` + `user_blocks`)
    const publicAuthorId = generateUuidV7();
    const privateAuthorId = generateUuidV7();
    const acceptedFollowerId = generateUuidV7();
    const pendingFollowerId = generateUuidV7();
    const blockedViewerId = generateUuidV7();

    const makeUserRow = (id: string, handle: string, isPrivate: boolean) => ({
      id,
      handle,
      displayName: handle,
      bio: '',
      emailCipher: Buffer.from(`cipher-${handle}`),
      emailHash: computeEmailBlindIndex(`${handle}@example.com`, config.emailBlindIndexKey),
      avatarStyle: 0,
      avatarSeed: handle,
      isPrivate,
      role: 'user' as const,
      trustTier: 0,
      followerCount: 0,
      followingCount: 0,
      ageVerifiedAt: currentNow,
      jurisdictionTier: '13_plus' as const,
      createdAt: currentNow,
    });

    await db
      .insert(users)
      .values([
        makeUserRow(publicAuthorId, 'pub_author', false),
        makeUserRow(privateAuthorId, 'priv_author', true),
        makeUserRow(acceptedFollowerId, 'accepted_fan', false),
        makeUserRow(pendingFollowerId, 'pending_fan', false),
        makeUserRow(blockedViewerId, 'blocked_user', false),
      ]);

    // Case-insensitive CITEXT uniqueness check (`PUB_AUTHOR` collides with `pub_author`)
    await expect(
      db.insert(users).values(makeUserRow(generateUuidV7(), 'PUB_AUTHOR', false)),
    ).rejects.toThrow();

    // Self-follow CHECK constraint rejection
    await expect(
      db.insert(follows).values({
        followerId: publicAuthorId,
        followeeId: publicAuthorId,
        status: 'accepted',
      }),
    ).rejects.toThrow();

    await db.insert(follows).values([
      {
        followerId: acceptedFollowerId,
        followeeId: privateAuthorId,
        status: 'accepted',
      },
      {
        followerId: pendingFollowerId,
        followeeId: privateAuthorId,
        status: 'pending',
      },
    ]);

    await db.insert(userBlocks).values({
      blockerId: publicAuthorId,
      blockedId: blockedViewerId,
    });

    const pubPostId = generateUuidV7();
    const privPostId = generateUuidV7();
    await db.insert(posts).values([
      {
        id: pubPostId,
        authorId: publicAuthorId,
        content: 'Public post',
        graphemeCount: 11,
      },
      {
        id: privPostId,
        authorId: privateAuthorId,
        content: 'Private post',
        graphemeCount: 12,
      },
    ]);

    // Anonymous viewer sees only public post
    const anonPosts = await db
      .select({ id: posts.id })
      .from(posts)
      .where(buildAccountVisibilitySql(posts.authorId, null));
    expect(anonPosts.map((p) => p.id)).toEqual([pubPostId]);

    // Pending follower sees only public post (v2 private seam hides pending followee)
    const pendingPosts = await db
      .select({ id: posts.id })
      .from(posts)
      .where(buildAccountVisibilitySql(posts.authorId, pendingFollowerId));
    expect(pendingPosts.map((p) => p.id)).toEqual([pubPostId]);

    // Accepted follower sees BOTH public and private posts
    const acceptedPosts = await db
      .select({ id: posts.id })
      .from(posts)
      .where(buildAccountVisibilitySql(posts.authorId, acceptedFollowerId));
    expect(new Set(acceptedPosts.map((p) => p.id))).toEqual(new Set([pubPostId, privPostId]));

    // Blocked user cannot see blocker's public post
    const blockedPosts = await db
      .select({ id: posts.id })
      .from(posts)
      .where(buildAccountVisibilitySql(posts.authorId, blockedViewerId));
    expect(blockedPosts).toEqual([]);
  });

  it('enforces sliding-window Postgres UNLOGGED rate limits without phantom flood carry-over', async () => {
    const windowMs = 60_000;
    const baseMs = Date.UTC(2026, 11, 28, 12, 0, 0); // Exact minute boundary

    // Window 1 at t = +0s: allow 4 hits (limit = 4)
    for (let i = 1; i <= 4; i += 1) {
      const res = await checkSlidingRateLimit(db, {
        bucketKey: 'test:sliding',
        limit: 4,
        windowMs,
        now: new Date(baseMs),
      });
      expect(res.allowed).toBe(true);
    }

    // Spam 10 rejected hits at t = +30s; must all fail AND must NOT inflate curr_hits past 4
    for (let i = 0; i < 10; i += 1) {
      const blocked = await checkSlidingRateLimit(db, {
        bucketKey: 'test:sliding',
        limit: 4,
        windowMs,
        now: new Date(baseMs + 30_000),
      });
      expect(blocked.allowed).toBe(false);
      expect(blocked.remaining).toBe(0);
    }

    // Halfway into Window 2 (t = +90s => elapsedRatio = 0.5, prevWeight = 0.5):
    // Carry-over from Window 1 is 4 * 0.5 = 2.0, so exactly 2 new hits are admitted!
    const w2Hit1 = await checkSlidingRateLimit(db, {
      bucketKey: 'test:sliding',
      limit: 4,
      windowMs,
      now: new Date(baseMs + 90_000),
    });
    const w2Hit2 = await checkSlidingRateLimit(db, {
      bucketKey: 'test:sliding',
      limit: 4,
      windowMs,
      now: new Date(baseMs + 90_000),
    });
    const w2Hit3 = await checkSlidingRateLimit(db, {
      bucketKey: 'test:sliding',
      limit: 4,
      windowMs,
      now: new Date(baseMs + 90_000),
    });

    expect(w2Hit1.allowed).toBe(true);
    expect(w2Hit2.allowed).toBe(true);
    expect(w2Hit3.allowed).toBe(false);

    // 7-day compliance purge removes stale buckets while keeping recent ones
    await db.insert(rateLimitCounters).values({
      bucketKey: 'legacy:stale',
      windowStart: new Date(baseMs - 9 * 24 * 60 * 60 * 1000),
      hitCount: 3,
    });

    const purgedCount = await purgeExpiredRateLimitCounters(db, 7, new Date(baseMs + 90_000));
    expect(purgedCount).toBe(1);
  });

  it('enforces Turnstile, DB/env moderation blocklists, jurisdiction age gates, OTP lockout, and AES-256-GCM email storage', async () => {
    const { app, moderationBlocklist } = buildTestApp();

    // Seed confidential DB moderation rules (public repo safe!)
    await moderationBlocklist.upsertRule({
      kind: 'disposable_domain',
      pattern: 'db-throwaway.org',
      action: 'block',
    });
    await moderationBlocklist.upsertRule({
      kind: 'reserved_handle',
      pattern: 'vip_brand',
      action: 'block',
    });
    await moderationBlocklist.upsertRule({
      kind: 'keyword',
      pattern: 'dbtoxicphrase',
      action: 'block',
    });

    // 1. Missing Origin on /api/v1/auth/* mutation -> 403
    const noOriginRes = await app.request('/api/v1/auth/otp/request', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@example.com',
        turnstileToken: 'ok-token',
      }),
    });
    expect(noOriginRes.status).toBe(403);

    // 2. Disposable email blocked via baseline (`mailinator.com`), env (`env-burner.invalid`), and DB (`db-throwaway.org`)
    for (const badEmail of [
      'spam@mailinator.com',
      'sub@inbox.env-burner.invalid',
      'bot@db-throwaway.org',
    ]) {
      const dispRes = await app.request('/api/v1/auth/otp/request', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: APP_ORIGIN,
        },
        body: JSON.stringify({
          email: badEmail,
          turnstileToken: 'ok-token',
        }),
      });
      expect(dispRes.status).toBe(400);
      const dispJson = (await dispRes.json()) as { code: string };
      expect(dispJson.code).toBe('DISPOSABLE_EMAIL_NOT_ALLOWED');
    }

    // 3. Failed Turnstile token -> 403 TURNSTILE_FAILED
    const badTurnstileRes = await app.request('/api/v1/auth/otp/request', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
      },
      body: JSON.stringify({
        email: 'alice@example.com',
        turnstileToken: 'bad-turnstile-token',
      }),
    });
    expect(badTurnstileRes.status).toBe(403);
    expect(((await badTurnstileRes.json()) as { code: string }).code).toBe('TURNSTILE_FAILED');

    // 4. EEA 16+ Age Gate (`CF-IPCountry: DE` rejects 15-year-old born 2011 in Dec 2026)
    const underageDeRes = await app.request('/api/v1/auth/otp/request', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
        'CF-IPCountry': 'DE',
      },
      body: JSON.stringify({
        email: 'teen@example.de',
        turnstileToken: 'ok-token',
        birthYear: 2011,
        birthMonth: 5,
      }),
    });
    expect(underageDeRes.status).toBe(403);
    expect(((await underageDeRes.json()) as { code: string }).code).toBe('AGE_REQUIREMENT_NOT_MET');

    // 4b. 6th OTP request from the same default IP (127.0.0.1) within 10m hits IP sliding rate limit (429)
    const ipRateLimitedRes = await app.request('/api/v1/auth/otp/request', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: APP_ORIGIN },
      body: JSON.stringify({ email: 'sixth-hit@example.com', turnstileToken: 'ok-token' }),
    });
    expect(ipRateLimitedRes.status).toBe(429);
    expect(ipRateLimitedRes.headers.get('retry-after')).toBeTruthy();
    expect(((await ipRateLimitedRes.json()) as { code: string }).code).toBe('RATE_LIMITED');

    // 5. OTP max 5 wrong guesses brute-force lockout (from distinct client IP)
    const lockEmail = 'lockout@example.com';
    const reqLock = await app.request('/api/v1/auth/otp/request', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
        'X-Forwarded-For': '198.51.100.55',
      },
      body: JSON.stringify({ email: lockEmail, turnstileToken: 'ok-token' }),
    });
    expect(reqLock.status).toBe(200);
    const realLockCode = emailProvider.getLastCodeFor(lockEmail);
    expect(realLockCode).toMatch(/^\d{6}$/);
    const wrongCode = realLockCode === '000000' ? '999999' : '000000';

    for (let attempt = 1; attempt <= 4; attempt += 1) {
      const badAttempt = await app.request('/api/v1/auth/otp/verify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: APP_ORIGIN,
          'X-Forwarded-For': '198.51.100.55',
        },
        body: JSON.stringify({ email: lockEmail, code: wrongCode, birthYear: 1995 }),
      });
      expect(badAttempt.status).toBe(401);
    }

    // 5th wrong guess triggers lockout (429) and deletes the OTP row from `email_otps`
    const fifthAttempt = await app.request('/api/v1/auth/otp/verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
        'X-Forwarded-For': '198.51.100.55',
      },
      body: JSON.stringify({ email: lockEmail, code: wrongCode, birthYear: 1995 }),
    });
    expect(fifthAttempt.status).toBe(429);
    expect(((await fifthAttempt.json()) as { code: string }).code).toBe(
      'OTP_MAX_ATTEMPTS_EXCEEDED',
    );

    // Even submitting the real code afterwards fails because the OTP was burned
    const afterLockout = await app.request('/api/v1/auth/otp/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: APP_ORIGIN },
      body: JSON.stringify({ email: lockEmail, code: realLockCode, birthYear: 1995 }),
    });
    expect(afterLockout.status).toBe(401);

    // 6. Full valid signup flow (checking reserved/blocked handles first, then succeeding)
    const signupEmail = 'Alice.Founder@Example.com';
    const otpReqRes = await app.request('/api/v1/auth/otp/request', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
        'CF-IPCountry': 'GB',
        'X-Forwarded-For': '198.51.100.77',
      },
      body: JSON.stringify({
        email: signupEmail,
        turnstileToken: 'ok-token',
      }),
    });
    expect(otpReqRes.status).toBe(200);
    const otpCode = emailProvider.getLastCodeFor(signupEmail);
    expect(otpCode).toBeDefined();

    // Verifying new user without birthYear prompts 422 AGE_VERIFICATION_REQUIRED (16+ for GB) without burning OTP
    const missingAgeRes = await app.request('/api/v1/auth/otp/verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
        'CF-IPCountry': 'GB',
        'X-Forwarded-For': '198.51.100.77',
      },
      body: JSON.stringify({
        email: signupEmail,
        code: otpCode,
      }),
    });
    expect(missingAgeRes.status).toBe(422);
    const missingAgeJson = (await missingAgeRes.json()) as {
      code: string;
      minimumAge: number;
      jurisdictionTier: string;
    };
    expect(missingAgeJson.code).toBe('AGE_VERIFICATION_REQUIRED');
    expect(missingAgeJson.minimumAge).toBe(16);
    expect(missingAgeJson.jurisdictionTier).toBe('16_plus');

    // Reserved handle in DB (`vip_brand`) and env (`founder_reserved`) and blocked keyword (`dbtoxicphrase`) rejected without burning OTP
    for (const badHandle of ['vip_brand', 'founder_reserved']) {
      const reservedRes = await app.request('/api/v1/auth/otp/verify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: APP_ORIGIN,
          'CF-IPCountry': 'GB',
          'X-Forwarded-For': '198.51.100.77',
        },
        body: JSON.stringify({
          email: signupEmail,
          code: otpCode,
          birthYear: 2000,
          birthMonth: 3,
          handle: badHandle,
        }),
      });
      expect(reservedRes.status).toBe(400);
      expect(((await reservedRes.json()) as { code: string }).code).toBe('HANDLE_NOT_ALLOWED');
    }

    const blockedDisplayRes = await app.request('/api/v1/auth/otp/verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
        'CF-IPCountry': 'GB',
        'X-Forwarded-For': '198.51.100.77',
      },
      body: JSON.stringify({
        email: signupEmail,
        code: otpCode,
        birthYear: 2000,
        birthMonth: 3,
        handle: 'alice_uk',
        displayName: 'Hello dbtoxicphrase',
      }),
    });
    expect(blockedDisplayRes.status).toBe(400);
    expect(((await blockedDisplayRes.json()) as { code: string }).code).toBe(
      'DISPLAY_NAME_NOT_ALLOWED',
    );

    // Valid signup succeeds, sets `__Host-session` cookie, encrypts email at rest, and deletes OTP
    const verifyOkRes = await app.request('/api/v1/auth/otp/verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
        'CF-IPCountry': 'GB',
        'User-Agent': 'NewLeafPWA/1.0 iOS',
        'X-Forwarded-For': '198.51.100.77',
      },
      body: JSON.stringify({
        email: signupEmail,
        code: otpCode,
        birthYear: 2000,
        birthMonth: 3,
        handle: 'alice_uk',
        displayName: 'Alice UK',
      }),
    });
    expect(verifyOkRes.status).toBe(200);

    const { rawSetCookie, cookiePair } = extractSessionCookieHeader(verifyOkRes);
    expect(rawSetCookie).toContain('HttpOnly');
    expect(rawSetCookie).toContain('Secure');
    expect(rawSetCookie).toContain('SameSite=Lax');
    expect(rawSetCookie).toContain('Path=/');
    expect(rawSetCookie.toLowerCase()).not.toContain('domain=');

    const verifyJson = (await verifyOkRes.json()) as {
      ok: true;
      isNewUser: boolean;
      csrfToken: string;
      user: { id: string; handle: string; jurisdictionTier: string; isPrivate: boolean };
    };
    expect(verifyJson.isNewUser).toBe(true);
    expect(verifyJson.user.handle).toBe('alice_uk');
    expect(verifyJson.user.jurisdictionTier).toBe('16_plus');
    expect(verifyJson.user.isPrivate).toBe(false);

    // Inspect Postgres `users` row directly to verify AES-256-GCM encryption & blind index
    const dbUsers = await db.select().from(users).where(eq(users.id, verifyJson.user.id));
    const storedUser = dbUsers[0];
    if (!storedUser) {
      throw new Error('Expected stored user row in Postgres.');
    }
    expect(storedUser.emailCipher.toString('utf8')).not.toContain('alice');
    expect(decryptEmail(storedUser.emailCipher, config.emailEncryptionKey)).toBe(
      'alice.founder@example.com',
    );
    expect(
      storedUser.emailHash.equals(
        computeEmailBlindIndex('alice.founder@example.com', config.emailBlindIndexKey),
      ),
    ).toBe(true);

    // OTP row was consumed (one-time use)
    const remainingOtps = await db.select().from(emailOtps);
    expect(remainingOtps).toHaveLength(0);

    // 7. Enforce Origin + X-CSRF-Token on authenticated mutations (`/api/v1/auth/logout`)
    const sessionCheckRes = await app.request('/api/v1/auth/session', {
      headers: { Cookie: cookiePair },
    });
    expect(sessionCheckRes.status).toBe(200);
    const sessionCheckJson = (await sessionCheckRes.json()) as {
      authenticated: boolean;
      csrfToken: string;
    };
    expect(sessionCheckJson.authenticated).toBe(true);
    expect(sessionCheckJson.csrfToken).toBe(verifyJson.csrfToken);

    // Missing X-CSRF-Token -> 403
    const logoutNoCsrf = await app.request('/api/v1/auth/logout', {
      method: 'POST',
      headers: {
        Origin: APP_ORIGIN,
        Cookie: cookiePair,
      },
    });
    expect(logoutNoCsrf.status).toBe(403);
    expect(((await logoutNoCsrf.json()) as { code: string }).code).toBe('CSRF_TOKEN_INVALID');

    // Cross-site Origin -> 403
    const logoutEvilOrigin = await app.request('/api/v1/auth/logout', {
      method: 'POST',
      headers: {
        Origin: 'https://evil-attacker.example',
        Cookie: cookiePair,
        [CSRF_HEADER_NAME]: verifyJson.csrfToken,
      },
    });
    expect(logoutEvilOrigin.status).toBe(403);
    expect(((await logoutEvilOrigin.json()) as { code: string }).code).toBe('INVALID_ORIGIN');

    // Sec-Fetch-Site: cross-site -> 403
    const logoutCrossSite = await app.request('/api/v1/auth/logout', {
      method: 'POST',
      headers: {
        Origin: APP_ORIGIN,
        'Sec-Fetch-Site': 'cross-site',
        Cookie: cookiePair,
        [CSRF_HEADER_NAME]: verifyJson.csrfToken,
      },
    });
    expect(logoutCrossSite.status).toBe(403);

    // Valid Origin + X-CSRF-Token -> revokes session in Postgres & clears cookie
    const logoutOk = await app.request('/api/v1/auth/logout', {
      method: 'POST',
      headers: {
        Origin: APP_ORIGIN,
        Cookie: cookiePair,
        [CSRF_HEADER_NAME]: verifyJson.csrfToken,
      },
    });
    expect(logoutOk.status).toBe(200);

    const afterLogoutSession = await app.request('/api/v1/auth/session', {
      headers: { Cookie: cookiePair },
    });
    expect(((await afterLogoutSession.json()) as { authenticated: boolean }).authenticated).toBe(
      false,
    );
    expect(await db.select().from(sessions)).toHaveLength(0);

    // 8. Existing-user OTP re-login succeeds with `isNewUser: false` and no `birthYear` required
    await app.request('/api/v1/auth/otp/request', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
        'X-Forwarded-For': '198.51.100.88',
      },
      body: JSON.stringify({ email: signupEmail, turnstileToken: 'ok-token' }),
    });
    const reloginCode = emailProvider.getLastCodeFor(signupEmail);
    const reloginRes = await app.request('/api/v1/auth/otp/verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
        'X-Forwarded-For': '198.51.100.88',
      },
      body: JSON.stringify({ email: signupEmail, code: reloginCode }),
    });
    expect(reloginRes.status).toBe(200);
    expect(((await reloginRes.json()) as { isNewUser: boolean }).isNewUser).toBe(false);
  });

  it('completes end-to-end WebAuthn Passkey registration, 1-tap login, replay rejection, and clone counter detection', async () => {
    const { app } = buildTestApp();

    // 1. Create account via Email OTP first
    const email = 'passkey-hero@example.com';
    await app.request('/api/v1/auth/otp/request', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: APP_ORIGIN },
      body: JSON.stringify({ email, turnstileToken: 'ok-token' }),
    });
    const code = emailProvider.getLastCodeFor(email);
    if (!code) {
      throw new Error('Expected ConsoleEmailProvider to capture OTP code.');
    }

    const signupRes = await app.request('/api/v1/auth/otp/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: APP_ORIGIN },
      body: JSON.stringify({
        email,
        code,
        birthYear: 1998,
        birthMonth: 1,
        handle: 'passkey_hero',
        displayName: 'Passkey Hero',
      }),
    });
    expect(signupRes.status).toBe(200);
    const { cookiePair: otpCookie } = extractSessionCookieHeader(signupRes);
    const { csrfToken: otpCsrf, user: signedUpUser } = (await signupRes.json()) as {
      csrfToken: string;
      user: { id: string; handle: string };
    };

    // 2. Request WebAuthn registration options (requires session + Origin + X-CSRF-Token)
    const regOptsNoCsrf = await app.request('/api/v1/auth/passkey/register/options', {
      method: 'POST',
      headers: { Origin: APP_ORIGIN, Cookie: otpCookie },
    });
    expect(regOptsNoCsrf.status).toBe(403);

    const regOptsRes = await app.request('/api/v1/auth/passkey/register/options', {
      method: 'POST',
      headers: {
        Origin: APP_ORIGIN,
        Cookie: otpCookie,
        [CSRF_HEADER_NAME]: otpCsrf,
      },
    });
    expect(regOptsRes.status).toBe(200);
    const regOptsJson = (await regOptsRes.json()) as {
      ok: true;
      challengeId: string;
      options: PublicKeyCredentialCreationOptionsJSON;
    };
    expect(regOptsJson.options.rp.id).toBe('localhost');
    expect(regOptsJson.options.user.name).toBe('passkey_hero');

    // 3. Reject phishing-origin attestation (`https://phishing.example`)
    const virtualAuth = createVirtualPasskeyAuthenticator(APP_ORIGIN);
    const phishingRegOptsRes = await app.request('/api/v1/auth/passkey/register/options', {
      method: 'POST',
      headers: {
        Origin: APP_ORIGIN,
        Cookie: otpCookie,
        [CSRF_HEADER_NAME]: otpCsrf,
      },
    });
    const phishingOpts = (await phishingRegOptsRes.json()) as {
      challengeId: string;
      options: PublicKeyCredentialCreationOptionsJSON;
    };
    const phishingAttestation = virtualAuth.buildRegistrationResponse(phishingOpts.options, {
      origin: 'https://phishing.example',
    });

    const phishingVerifyRes = await app.request('/api/v1/auth/passkey/register/verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
        Cookie: otpCookie,
        [CSRF_HEADER_NAME]: otpCsrf,
      },
      body: JSON.stringify({
        challengeId: phishingOpts.challengeId,
        deviceLabel: 'Phished Key',
        response: phishingAttestation,
      }),
    });
    expect(phishingVerifyRes.status).toBe(400);
    expect(((await phishingVerifyRes.json()) as { code: string }).code).toBe(
      'PASSKEY_VERIFICATION_FAILED',
    );

    // 4. Complete genuine ES256 Passkey registration
    const validAttestation = virtualAuth.buildRegistrationResponse(regOptsJson.options, {
      initialCounter: 1,
    });
    const regVerifyRes = await app.request('/api/v1/auth/passkey/register/verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
        Cookie: otpCookie,
        [CSRF_HEADER_NAME]: otpCsrf,
      },
      body: JSON.stringify({
        challengeId: regOptsJson.challengeId,
        deviceLabel: 'iPhone 17 Face ID',
        response: validAttestation,
      }),
    });
    expect(regVerifyRes.status).toBe(200);
    const regVerifyJson = (await regVerifyRes.json()) as {
      ok: true;
      passkey: { credentialId: string; deviceLabel: string; signCount: number };
    };
    expect(regVerifyJson.passkey.credentialId).toBe(virtualAuth.credentialIdBase64Url);
    expect(regVerifyJson.passkey.deviceLabel).toBe('iPhone 17 Face ID');
    expect(regVerifyJson.passkey.signCount).toBe(1);

    // Replaying the same registration challenge fails immediately (single-use atomic DELETE)
    const replayRegRes = await app.request('/api/v1/auth/passkey/register/verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
        Cookie: otpCookie,
        [CSRF_HEADER_NAME]: otpCsrf,
      },
      body: JSON.stringify({
        challengeId: regOptsJson.challengeId,
        response: validAttestation,
      }),
    });
    expect(replayRegRes.status).toBe(400);
    expect(((await replayRegRes.json()) as { code: string }).code).toBe(
      'CHALLENGE_INVALID_OR_EXPIRED',
    );

    // List registered passkeys (never exposes `publicKey`)
    const listRes = await app.request('/api/v1/auth/passkeys', {
      headers: { Cookie: otpCookie },
    });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as {
      passkeys: Array<Record<string, unknown>>;
    };
    expect(listJson.passkeys).toHaveLength(1);
    expect(listJson.passkeys[0]?.publicKey).toBeUndefined();

    // 5. Log out of the OTP session, then re-login via 1-tap discoverable WebAuthn Passkey!
    await app.request('/api/v1/auth/logout', {
      method: 'POST',
      headers: {
        Origin: APP_ORIGIN,
        Cookie: otpCookie,
        [CSRF_HEADER_NAME]: otpCsrf,
      },
    });

    const authOptsRes = await app.request('/api/v1/auth/passkey/authenticate/options', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
      },
      body: JSON.stringify({}), // Discoverable usernameless login!
    });
    expect(authOptsRes.status).toBe(200);
    const authOptsJson = (await authOptsRes.json()) as {
      challengeId: string;
      options: PublicKeyCredentialRequestOptionsJSON;
    };

    const validAssertion = virtualAuth.buildAuthenticationResponse(authOptsJson.options, {
      explicitCounter: 2,
    });
    const authVerifyRes = await app.request('/api/v1/auth/passkey/authenticate/verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
      },
      body: JSON.stringify({
        challengeId: authOptsJson.challengeId,
        response: validAssertion,
      }),
    });
    expect(authVerifyRes.status).toBe(200);

    const { cookiePair: passkeySessionCookie } = extractSessionCookieHeader(authVerifyRes);
    const authVerifyJson = (await authVerifyRes.json()) as {
      ok: true;
      csrfToken: string;
      user: { id: string; handle: string };
    };
    expect(authVerifyJson.user.id).toBe(signedUpUser.id);
    expect(authVerifyJson.user.handle).toBe('passkey_hero');

    // Verify `sign_count` incremented to 2 in Postgres and `webauthn_challenges` is empty
    const dbCreds = await db.select().from(passkeyCredentials);
    expect(dbCreds[0]?.signCount).toBe(2);
    expect(await db.select().from(webauthnChallenges)).toHaveLength(0);

    // 6. Cloned authenticator counter anomaly (`explicitCounter: 2` <= stored `sign_count: 2`) -> 401 PASSKEY_COUNTER_ANOMALY
    const cloneOptsRes = await app.request('/api/v1/auth/passkey/authenticate/options', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
      },
      body: JSON.stringify({ handle: 'passkey_hero' }),
    });
    const cloneOptsJson = (await cloneOptsRes.json()) as {
      challengeId: string;
      options: PublicKeyCredentialRequestOptionsJSON;
    };
    expect(cloneOptsJson.options.allowCredentials).toHaveLength(1);

    const clonedAssertion = virtualAuth.buildAuthenticationResponse(cloneOptsJson.options, {
      explicitCounter: 2, // Non-incrementing counter!
    });
    const cloneVerifyRes = await app.request('/api/v1/auth/passkey/authenticate/verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: APP_ORIGIN,
      },
      body: JSON.stringify({
        challengeId: cloneOptsJson.challengeId,
        response: clonedAssertion,
      }),
    });
    expect(cloneVerifyRes.status).toBe(401);
    expect(((await cloneVerifyRes.json()) as { code: string }).code).toBe(
      'PASSKEY_COUNTER_ANOMALY',
    );

    // 7. Delete passkey via authenticated endpoint (`Origin` + `X-CSRF-Token`)
    const delRes = await app.request(`/api/v1/auth/passkeys/${virtualAuth.credentialIdBase64Url}`, {
      method: 'DELETE',
      headers: {
        Origin: APP_ORIGIN,
        Cookie: passkeySessionCookie,
        [CSRF_HEADER_NAME]: authVerifyJson.csrfToken,
      },
    });
    expect(delRes.status).toBe(200);
    expect(await db.select().from(passkeyCredentials)).toHaveLength(0);
  });
});
