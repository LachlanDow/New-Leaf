import { randomBytes } from 'node:crypto';
import {
  type JurisdictionTier,
  type OtpRequest,
  type OtpVerifyRequest,
  generateUuidV7,
  verifyMinimumAge,
} from '@newleaf/shared';
import { eq, lt, sql } from 'drizzle-orm';
import type { AppConfig } from '../config.js';
import type { AppDatabase } from '../db/client.js';
import { emailOtps, users } from '../db/schema.js';
import {
  computeEmailBlindIndex,
  constantTimeBufferEqual,
  encryptEmail,
  generateOtpCode,
  hashOtpCode,
  normalizeEmail,
} from '../security/crypto.js';
import type { ModerationBlocklistService } from '../security/moderation-blocklist.js';
import { checkSlidingRateLimit } from '../security/rate-limiter.js';
import type { EmailProvider } from './email-provider.js';
import {
  type AuthenticatedUserView,
  type CreatedSessionResult,
  createOpaqueSession,
  toAuthenticatedUserView,
} from './session.js';
import type { TurnstileVerifier } from './turnstile.js';

export const OTP_TTL_MINUTES = 10;
export const OTP_TTL_MS = OTP_TTL_MINUTES * 60 * 1000;
export const OTP_MAX_ATTEMPTS = 5;
const OTP_PER_EMAIL_LIMIT_PER_WINDOW = 3;

export type OtpRequestOutcome =
  | { ok: true; expiresInSeconds: number }
  | {
      ok: false;
      status: 400 | 403 | 429 | 502;
      code:
        | 'DISPOSABLE_EMAIL_NOT_ALLOWED'
        | 'AGE_REQUIREMENT_NOT_MET'
        | 'TURNSTILE_FAILED'
        | 'RATE_LIMITED'
        | 'EMAIL_DELIVERY_FAILED';
      error: string;
    };

export type OtpVerifyOutcome =
  | {
      ok: true;
      isNewUser: boolean;
      user: AuthenticatedUserView;
      session: CreatedSessionResult;
    }
  | {
      ok: false;
      status: 400 | 401 | 403 | 409 | 422 | 429;
      code:
        | 'OTP_INVALID_OR_EXPIRED'
        | 'OTP_MAX_ATTEMPTS_EXCEEDED'
        | 'AGE_VERIFICATION_REQUIRED'
        | 'AGE_REQUIREMENT_NOT_MET'
        | 'HANDLE_NOT_ALLOWED'
        | 'HANDLE_TAKEN'
        | 'DISPLAY_NAME_NOT_ALLOWED'
        | 'ACCOUNT_SUSPENDED'
        | 'ACCOUNT_DELETED';
      error: string;
      minimumAge?: 13 | 16;
      jurisdictionTier?: JurisdictionTier;
    };

const INVALID_OR_EXPIRED_OTP_ERROR: OtpVerifyOutcome = {
  ok: false,
  status: 401,
  code: 'OTP_INVALID_OR_EXPIRED',
  error: 'Invalid or expired verification code.',
};

const MAX_ATTEMPTS_EXCEEDED_ERROR: OtpVerifyOutcome = {
  ok: false,
  status: 429,
  code: 'OTP_MAX_ATTEMPTS_EXCEEDED',
  error: 'Maximum verification attempts exceeded. Request a new code.',
};

// ============================================================================
// HANDLE ALLOCATION HELPERS
// ============================================================================

const generateRandomStarterHandle = (): string => `u_${randomBytes(5).toString('hex')}`;

const isHandleTakenInDatabase = async (db: AppDatabase, handle: string): Promise<boolean> => {
  const existing = await db
    .select({ id: users.id })
    .from(users)
    .where(eq(users.handle, handle))
    .limit(1);
  return existing.length > 0;
};

const allocateUniqueHandle = async (
  db: AppDatabase,
  moderationBlocklist: ModerationBlocklistService,
  requestedHandle: string | undefined,
): Promise<
  | { ok: true; handle: string }
  | { ok: false; code: 'HANDLE_NOT_ALLOWED' | 'HANDLE_TAKEN'; error: string }
> => {
  if (requestedHandle) {
    const cleanHandle = requestedHandle.trim();
    const moderationResult = await moderationBlocklist.checkHandleAllowed(cleanHandle);
    if (!moderationResult.allowed) {
      return {
        ok: false,
        code: 'HANDLE_NOT_ALLOWED',
        error: moderationResult.reason ?? 'Requested handle is not allowed.',
      };
    }

    if (await isHandleTakenInDatabase(db, cleanHandle)) {
      return { ok: false, code: 'HANDLE_TAKEN', error: 'That @handle is already taken.' };
    }

    return { ok: true, handle: cleanHandle };
  }

  for (let attempt = 0; attempt < 10; attempt += 1) {
    const candidate = generateRandomStarterHandle();
    const moderationResult = await moderationBlocklist.checkHandleAllowed(candidate);
    if (!moderationResult.allowed) continue;

    if (!(await isHandleTakenInDatabase(db, candidate))) {
      return { ok: true, handle: candidate };
    }
  }

  throw new Error('Unable to allocate a unique starter handle.');
};

// ============================================================================
// OTP REQUEST HELPERS (`POST /api/v1/auth/otp/request`)
// ============================================================================

const checkPerEmailOtpRateLimit = async (
  db: AppDatabase,
  emailHash: Buffer,
  now: Date,
): Promise<boolean> => {
  const shortEmailHashHex = emailHash.subarray(0, 16).toString('hex');
  const rateLimit = await checkSlidingRateLimit(db, {
    bucketKey: `otp:email:${shortEmailHashHex}`,
    limit: OTP_PER_EMAIL_LIMIT_PER_WINDOW,
    windowMs: OTP_TTL_MS,
    now,
  });
  return rateLimit.allowed;
};

const upsertHashedOtpRecord = async (
  db: AppDatabase,
  params: { emailHash: Buffer; codeHash: Buffer; now: Date },
): Promise<void> => {
  const expiresAt = new Date(params.now.getTime() + OTP_TTL_MS);

  await db
    .insert(emailOtps)
    .values({
      emailHash: params.emailHash,
      codeHash: params.codeHash,
      attemptCount: 0,
      expiresAt,
      createdAt: params.now,
    })
    .onConflictDoUpdate({
      target: emailOtps.emailHash,
      set: {
        codeHash: params.codeHash,
        attemptCount: 0,
        expiresAt,
        createdAt: params.now,
      },
    });
};

/**
 * Validates Turnstile + disposable email + per-email sliding rate limit, stores an
 * HMAC-SHA256 hashed 6-digit CSPRNG OTP in `UNLOGGED` `email_otps`, and sends via `EmailProvider`.
 */
export const requestEmailOtp = async (
  deps: {
    db: AppDatabase;
    config: AppConfig;
    turnstileVerifier: TurnstileVerifier;
    emailProvider: EmailProvider;
    moderationBlocklist: ModerationBlocklistService;
  },
  input: {
    payload: OtpRequest;
    remoteIp?: string | undefined;
    countryCode?: string | undefined;
    now?: Date | undefined;
  },
): Promise<OtpRequestOutcome> => {
  const now = input.now ?? new Date();
  const normalizedEmail = normalizeEmail(input.payload.email);

  // 1. Block disposable/temporary email providers (baseline + env + DB rules)
  if (await deps.moderationBlocklist.isDisposableEmail(normalizedEmail)) {
    return {
      ok: false,
      status: 400,
      code: 'DISPOSABLE_EMAIL_NOT_ALLOWED',
      error: 'Disposable or temporary email addresses are not supported.',
    };
  }

  // 2. If birthYear was provided upfront, enforce jurisdiction age gate before sending email
  if (input.payload.birthYear !== undefined) {
    const ageCheck = verifyMinimumAge({
      birthYear: input.payload.birthYear,
      birthMonth: input.payload.birthMonth,
      countryCode: input.countryCode,
      now,
    });
    if (!ageCheck.allowed) {
      return {
        ok: false,
        status: 403,
        code: 'AGE_REQUIREMENT_NOT_MET',
        error: `You must be at least ${String(ageCheck.minimumAge)} years old in your region.`,
      };
    }
  }

  // 3. Verify Cloudflare Turnstile bot challenge
  const turnstile = await deps.turnstileVerifier.verify({
    token: input.payload.turnstileToken,
    remoteIp: input.remoteIp,
  });
  if (!turnstile.success) {
    return {
      ok: false,
      status: 403,
      code: 'TURNSTILE_FAILED',
      error: 'Bot verification failed. Please refresh and try again.',
    };
  }

  // 4. Enforce per-email send quota so an attacker cannot flood a target's inbox
  const emailHash = computeEmailBlindIndex(normalizedEmail, deps.config.emailBlindIndexKey);
  const withinEmailQuota = await checkPerEmailOtpRateLimit(deps.db, emailHash, now);
  if (!withinEmailQuota) {
    return {
      ok: false,
      status: 429,
      code: 'RATE_LIMITED',
      error: 'Too many verification codes sent to this address. Please wait a few minutes.',
    };
  }

  // 5. Generate 6-digit CSPRNG code, store HMAC in UNLOGGED `email_otps`, and send email
  const code = generateOtpCode();
  const codeHash = hashOtpCode(code, emailHash, deps.config.otpPepper);
  await upsertHashedOtpRecord(deps.db, { emailHash, codeHash, now });

  try {
    await deps.emailProvider.sendOtpEmail({
      to: normalizedEmail,
      code,
      expiresInMinutes: OTP_TTL_MINUTES,
    });
  } catch {
    return {
      ok: false,
      status: 502,
      code: 'EMAIL_DELIVERY_FAILED',
      error: 'Unable to send verification email right now. Please try again shortly.',
    };
  }

  return { ok: true, expiresInSeconds: OTP_TTL_MINUTES * 60 };
};

// ============================================================================
// OTP VERIFICATION HELPERS (`POST /api/v1/auth/otp/verify`)
// ============================================================================

const deleteOtpByEmailHash = async (db: AppDatabase, emailHash: Buffer): Promise<boolean> => {
  const deleted = await db
    .delete(emailOtps)
    .where(eq(emailOtps.emailHash, emailHash))
    .returning({ emailHash: emailOtps.emailHash });
  return deleted.length > 0;
};

const recordFailedOtpGuess = async (
  db: AppDatabase,
  emailHash: Buffer,
  previousAttempts: number,
): Promise<OtpVerifyOutcome> => {
  const updated = await db
    .update(emailOtps)
    .set({ attemptCount: sql`${emailOtps.attemptCount} + 1` })
    .where(eq(emailOtps.emailHash, emailHash))
    .returning({ attemptCount: emailOtps.attemptCount });

  const newAttemptCount = updated[0]?.attemptCount ?? previousAttempts + 1;
  if (newAttemptCount >= OTP_MAX_ATTEMPTS) {
    await deleteOtpByEmailHash(db, emailHash);
    return MAX_ATTEMPTS_EXCEEDED_ERROR;
  }

  return INVALID_OR_EXPIRED_OTP_ERROR;
};

const completeExistingUserOtpLogin = async (params: {
  db: AppDatabase;
  config: AppConfig;
  existingUser: typeof users.$inferSelect;
  emailHash: Buffer;
  userAgent: string | undefined;
  now: Date;
}): Promise<OtpVerifyOutcome> => {
  const otpWasConsumed = await deleteOtpByEmailHash(params.db, params.emailHash);
  if (!otpWasConsumed) {
    return INVALID_OR_EXPIRED_OTP_ERROR;
  }

  if (params.existingUser.deletedAt !== null) {
    return {
      ok: false,
      status: 403,
      code: 'ACCOUNT_DELETED',
      error: 'This account is scheduled for deletion.',
    };
  }

  if (params.existingUser.suspendedAt !== null) {
    return {
      ok: false,
      status: 403,
      code: 'ACCOUNT_SUSPENDED',
      error: 'This account has been suspended.',
    };
  }

  const session = await createOpaqueSession(params.db, params.config, {
    userId: params.existingUser.id,
    userAgent: params.userAgent,
    now: params.now,
  });

  return {
    ok: true,
    isNewUser: false,
    user: toAuthenticatedUserView(params.existingUser),
    session,
  };
};

const completeNewUserOtpSignup = async (params: {
  db: AppDatabase;
  config: AppConfig;
  moderationBlocklist: ModerationBlocklistService;
  payload: OtpVerifyRequest;
  normalizedEmail: string;
  emailHash: Buffer;
  countryCode: string | undefined;
  userAgent: string | undefined;
  now: Date;
}): Promise<OtpVerifyOutcome> => {
  const { db, config, moderationBlocklist, payload, emailHash, now } = params;

  // 1. Require birthYear for brand-new signups (do not burn valid OTP yet so UI can prompt for age)
  if (payload.birthYear === undefined) {
    const regionRule = verifyMinimumAge({
      birthYear: now.getUTCFullYear(),
      countryCode: params.countryCode,
      now,
    });
    return {
      ok: false,
      status: 422,
      code: 'AGE_VERIFICATION_REQUIRED',
      error: 'Birth year is required to complete new account signup.',
      minimumAge: regionRule.minimumAge,
      jurisdictionTier: regionRule.jurisdictionTier,
    };
  }

  // 2. Enforce statutory 13+ (16+ EEA/UK) minimum age; burn OTP immediately if underage
  const ageCheck = verifyMinimumAge({
    birthYear: payload.birthYear,
    birthMonth: payload.birthMonth,
    countryCode: params.countryCode,
    now,
  });
  if (!ageCheck.allowed) {
    await deleteOtpByEmailHash(db, emailHash);
    return {
      ok: false,
      status: 403,
      code: 'AGE_REQUIREMENT_NOT_MET',
      error: `You must be at least ${String(ageCheck.minimumAge)} years old in your region.`,
      minimumAge: ageCheck.minimumAge,
      jurisdictionTier: ageCheck.jurisdictionTier,
    };
  }

  // 3. Validate optional displayName and @handle against DB/env moderation blocklists
  if (payload.displayName !== undefined) {
    const displayEvaluation = await moderationBlocklist.evaluateText(payload.displayName);
    if (!displayEvaluation.allowed) {
      return {
        ok: false,
        status: 400,
        code: 'DISPLAY_NAME_NOT_ALLOWED',
        error: 'Display name contains disallowed terms.',
      };
    }
  }

  const handleAllocation = await allocateUniqueHandle(db, moderationBlocklist, payload.handle);
  if (!handleAllocation.ok) {
    return {
      ok: false,
      status: handleAllocation.code === 'HANDLE_TAKEN' ? 409 : 400,
      code: handleAllocation.code,
      error: handleAllocation.error,
    };
  }

  // 4. Atomically consume OTP and insert user with AES-256-GCM encrypted email + blind index
  const emailCipher = encryptEmail(params.normalizedEmail, config.emailEncryptionKey);
  const displayName = payload.displayName?.trim() || handleAllocation.handle;

  const createdUser = await db.transaction(async (tx) => {
    const consumed = await tx
      .delete(emailOtps)
      .where(eq(emailOtps.emailHash, emailHash))
      .returning({ emailHash: emailOtps.emailHash });

    if (consumed.length === 0) return null;

    const inserted = await tx
      .insert(users)
      .values({
        id: generateUuidV7(now.getTime()),
        handle: handleAllocation.handle,
        displayName,
        bio: '',
        emailCipher,
        emailHash,
        avatarStyle: 0,
        avatarSeed: randomBytes(16).toString('hex'),
        isPrivate: false, // v2 privacy seam: locked FALSE in v1
        role: 'user',
        trustTier: 0,
        followerCount: 0,
        followingCount: 0,
        ageVerifiedAt: now,
        jurisdictionTier: ageCheck.jurisdictionTier,
        createdAt: now,
      })
      .returning();

    return inserted[0] ?? null;
  });

  if (!createdUser) {
    return INVALID_OR_EXPIRED_OTP_ERROR;
  }

  const session = await createOpaqueSession(db, config, {
    userId: createdUser.id,
    userAgent: params.userAgent,
    now,
  });

  return {
    ok: true,
    isNewUser: true,
    user: toAuthenticatedUserView(createdUser),
    session,
  };
};

/**
 * Verifies a 6-digit OTP in constant time (max 5 attempts, 10-min TTL), logs in existing users
 * or creates new accounts with AES-256-GCM encrypted email, and issues an opaque `__Host-session`.
 */
export const verifyEmailOtp = async (
  deps: {
    db: AppDatabase;
    config: AppConfig;
    moderationBlocklist: ModerationBlocklistService;
  },
  input: {
    payload: OtpVerifyRequest;
    countryCode?: string | undefined;
    userAgent?: string | undefined;
    now?: Date | undefined;
  },
): Promise<OtpVerifyOutcome> => {
  const now = input.now ?? new Date();
  const normalizedEmail = normalizeEmail(input.payload.email);
  const emailHash = computeEmailBlindIndex(normalizedEmail, deps.config.emailBlindIndexKey);

  // 1. Fetch active OTP challenge for this blind-indexed email
  const otpRows = await deps.db
    .select()
    .from(emailOtps)
    .where(eq(emailOtps.emailHash, emailHash))
    .limit(1);

  const otpRecord = otpRows[0];
  if (!otpRecord) {
    return INVALID_OR_EXPIRED_OTP_ERROR;
  }

  // 2. Reject and clean up expired or locked-out OTP challenges
  if (otpRecord.expiresAt.getTime() <= now.getTime()) {
    await deleteOtpByEmailHash(deps.db, emailHash);
    return INVALID_OR_EXPIRED_OTP_ERROR;
  }

  if (otpRecord.attemptCount >= OTP_MAX_ATTEMPTS) {
    await deleteOtpByEmailHash(deps.db, emailHash);
    return MAX_ATTEMPTS_EXCEEDED_ERROR;
  }

  // 3. Constant-time HMAC verification against submitted 6-digit code
  const expectedCodeHash = hashOtpCode(input.payload.code, emailHash, deps.config.otpPepper);
  const isCodeValid = constantTimeBufferEqual(expectedCodeHash, otpRecord.codeHash);

  if (!isCodeValid) {
    return recordFailedOtpGuess(deps.db, emailHash, otpRecord.attemptCount);
  }

  // 4. Branch cleanly between existing-account login and new-account signup
  const existingUsers = await deps.db
    .select()
    .from(users)
    .where(eq(users.emailHash, emailHash))
    .limit(1);

  const existingUser = existingUsers[0];
  if (existingUser) {
    return completeExistingUserOtpLogin({
      db: deps.db,
      config: deps.config,
      existingUser,
      emailHash,
      userAgent: input.userAgent,
      now,
    });
  }

  return completeNewUserOtpSignup({
    db: deps.db,
    config: deps.config,
    moderationBlocklist: deps.moderationBlocklist,
    payload: input.payload,
    normalizedEmail,
    emailHash,
    countryCode: input.countryCode,
    userAgent: input.userAgent,
    now,
  });
};

export const purgeExpiredEmailOtps = async (
  db: AppDatabase,
  now: Date = new Date(),
): Promise<number> => {
  const deleted = await db
    .delete(emailOtps)
    .where(lt(emailOtps.expiresAt, now))
    .returning({ emailHash: emailOtps.emailHash });
  return deleted.length;
};
