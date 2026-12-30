import { generateUuidV7 } from '@newleaf/shared';
import {
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { and, desc, eq, gt, lt } from 'drizzle-orm';
import type { AppConfig } from '../config.js';
import type { AppDatabase } from '../db/client.js';
import { passkeyCredentials, users, webauthnChallenges } from '../db/schema.js';
import { uuidToBytes } from '../security/crypto.js';
import {
  type AuthenticatedUserView,
  type CreatedSessionResult,
  createOpaqueSession,
  toAuthenticatedUserView,
} from './session.js';

export const WEBAUTHN_CHALLENGE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

export interface PasskeySummaryView {
  credentialId: string;
  deviceLabel: string;
  transports: string[];
  signCount: number;
  lastUsedAt: string | null;
  createdAt: string;
}

export type FinishPasskeyRegistrationOutcome =
  | { ok: true; passkey: PasskeySummaryView }
  | {
      ok: false;
      status: 400 | 401 | 409;
      code:
        | 'CHALLENGE_INVALID_OR_EXPIRED'
        | 'PASSKEY_VERIFICATION_FAILED'
        | 'PASSKEY_ALREADY_REGISTERED';
      error: string;
    };

export type FinishPasskeyAuthenticationOutcome =
  | {
      ok: true;
      user: AuthenticatedUserView;
      session: CreatedSessionResult;
    }
  | {
      ok: false;
      status: 400 | 401 | 403;
      code:
        | 'CHALLENGE_INVALID_OR_EXPIRED'
        | 'PASSKEY_NOT_FOUND'
        | 'PASSKEY_VERIFICATION_FAILED'
        | 'PASSKEY_COUNTER_ANOMALY'
        | 'ACCOUNT_SUSPENDED'
        | 'ACCOUNT_DELETED';
      error: string;
    };

// ============================================================================
// SHARED WEBAUTHN HELPERS
// ============================================================================

const toUint8ArrayBuffer = (buf: Buffer): Uint8Array<ArrayBuffer> => {
  const copy = new Uint8Array(new ArrayBuffer(buf.byteLength));
  copy.set(buf);
  return copy;
};

const toPasskeySummaryView = (row: typeof passkeyCredentials.$inferSelect): PasskeySummaryView => ({
  credentialId: row.credentialId.toString('base64url'),
  deviceLabel: row.deviceLabel,
  transports: row.transports,
  signCount: row.signCount,
  lastUsedAt: row.lastUsedAt ? row.lastUsedAt.toISOString() : null,
  createdAt: row.createdAt.toISOString(),
});

const storeWebauthnChallenge = async (
  db: AppDatabase,
  params: {
    userId: string | null;
    base64UrlChallenge: string;
    purpose: 'register' | 'authenticate';
    now: Date;
  },
): Promise<string> => {
  const challengeId = generateUuidV7(params.now.getTime());
  const challengeBytes = Buffer.from(params.base64UrlChallenge, 'base64url');
  const expiresAt = new Date(params.now.getTime() + WEBAUTHN_CHALLENGE_TTL_MS);

  await db.insert(webauthnChallenges).values({
    challengeId,
    userId: params.userId,
    challengeBytes,
    purpose: params.purpose,
    expiresAt,
  });

  return challengeId;
};

/**
 * Atomically deletes and returns a valid unexpired WebAuthn challenge so that
 * replay attacks (even concurrent duplicate submissions) can never reuse a challenge.
 */
const consumeSingleUseChallenge = async (
  db: AppDatabase,
  params: {
    challengeId: string;
    purpose: 'register' | 'authenticate';
    expectedUserId?: string;
    now: Date;
  },
): Promise<typeof webauthnChallenges.$inferSelect | null> => {
  const conditions = [
    eq(webauthnChallenges.challengeId, params.challengeId),
    eq(webauthnChallenges.purpose, params.purpose),
    gt(webauthnChallenges.expiresAt, params.now),
  ];

  if (params.expectedUserId !== undefined) {
    conditions.push(eq(webauthnChallenges.userId, params.expectedUserId));
  }

  const consumed = await db
    .delete(webauthnChallenges)
    .where(and(...conditions))
    .returning();

  return consumed[0] ?? null;
};

/**
 * WebAuthn spec §6.1.3: authenticators that implement signature counters (> 0)
 * must strictly increment on every assertion; non-incrementing counters indicate cloning.
 */
const isSignatureCounterCloned = (storedCounter: number, newCounter: number): boolean =>
  (storedCounter > 0 || newCounter > 0) && newCounter <= storedCounter;

// ============================================================================
// PASSKEY REGISTRATION CEREMONY
// ============================================================================

/**
 * Generates WebAuthn registration options for an authenticated user and persists a single-use
 * challenge in the `UNLOGGED` `webauthn_challenges` table.
 */
export const beginPasskeyRegistration = async (
  db: AppDatabase,
  config: AppConfig,
  input: {
    user: AuthenticatedUserView;
    now?: Date | undefined;
  },
): Promise<{
  challengeId: string;
  options: PublicKeyCredentialCreationOptionsJSON;
}> => {
  const now = input.now ?? new Date();

  const existingPasskeys = await db
    .select({
      credentialId: passkeyCredentials.credentialId,
      transports: passkeyCredentials.transports,
    })
    .from(passkeyCredentials)
    .where(eq(passkeyCredentials.userId, input.user.id));

  const options = await generateRegistrationOptions({
    rpName: config.webauthnRpName,
    rpID: config.webauthnRpId,
    userName: input.user.handle,
    userDisplayName: input.user.displayName,
    userID: uuidToBytes(input.user.id),
    attestationType: 'none',
    authenticatorSelection: {
      residentKey: 'required',
      userVerification: 'required',
    },
    excludeCredentials: existingPasskeys.map((cred) => ({
      id: cred.credentialId.toString('base64url'),
      transports: cred.transports,
    })),
  });

  const challengeId = await storeWebauthnChallenge(db, {
    userId: input.user.id,
    base64UrlChallenge: options.challenge,
    purpose: 'register',
    now,
  });

  return { challengeId, options };
};

const verifyRegistrationAttestationSafely = async (
  config: AppConfig,
  response: RegistrationResponseJSON,
  expectedChallenge: string,
) => {
  try {
    return await verifyRegistrationResponse({
      response,
      expectedChallenge,
      expectedOrigin: config.allowedOrigins,
      expectedRPID: config.webauthnRpId,
      requireUserVerification: true,
    });
  } catch {
    return null;
  }
};

/**
 * Atomically consumes the single-use registration challenge, verifies the WebAuthn attestation
 * response via `@simplewebauthn/server`, and stores the public key in `passkey_credentials`.
 */
export const finishPasskeyRegistration = async (
  db: AppDatabase,
  config: AppConfig,
  input: {
    user: AuthenticatedUserView;
    challengeId: string;
    response: RegistrationResponseJSON;
    deviceLabel?: string | undefined;
    now?: Date | undefined;
  },
): Promise<FinishPasskeyRegistrationOutcome> => {
  const now = input.now ?? new Date();

  // 1. Atomically consume the single-use registration challenge
  const challengeRecord = await consumeSingleUseChallenge(db, {
    challengeId: input.challengeId,
    purpose: 'register',
    expectedUserId: input.user.id,
    now,
  });

  if (!challengeRecord) {
    return {
      ok: false,
      status: 400,
      code: 'CHALLENGE_INVALID_OR_EXPIRED',
      error: 'Passkey registration challenge is invalid or has expired.',
    };
  }

  // 2. Cryptographically verify WebAuthn origin, RP ID, UV flag, and attestation
  const expectedChallenge = challengeRecord.challengeBytes.toString('base64url');
  const verification = await verifyRegistrationAttestationSafely(
    config,
    input.response,
    expectedChallenge,
  );

  if (!verification?.verified || !verification.registrationInfo) {
    return {
      ok: false,
      status: 400,
      code: 'PASSKEY_VERIFICATION_FAILED',
      error: 'Passkey attestation verification failed.',
    };
  }

  // 3. Guard against duplicate credential IDs and persist public key
  const { credential } = verification.registrationInfo;
  const credentialIdBuf = Buffer.from(credential.id, 'base64url');
  const publicKeyBuf = Buffer.from(credential.publicKey);

  const duplicate = await db
    .select({ credentialId: passkeyCredentials.credentialId })
    .from(passkeyCredentials)
    .where(eq(passkeyCredentials.credentialId, credentialIdBuf))
    .limit(1);

  if (duplicate.length > 0) {
    return {
      ok: false,
      status: 409,
      code: 'PASSKEY_ALREADY_REGISTERED',
      error: 'This passkey is already registered.',
    };
  }

  const transports = credential.transports ?? input.response.response.transports ?? [];
  const deviceLabel = input.deviceLabel?.trim() || 'Passkey';

  const inserted = await db
    .insert(passkeyCredentials)
    .values({
      credentialId: credentialIdBuf,
      userId: input.user.id,
      publicKey: publicKeyBuf,
      signCount: credential.counter,
      transports,
      deviceLabel,
      lastUsedAt: now,
      createdAt: now,
    })
    .returning();

  const savedCredential = inserted[0];
  if (!savedCredential) {
    throw new Error('Failed to persist verified passkey credential.');
  }

  return {
    ok: true,
    passkey: toPasskeySummaryView(savedCredential),
  };
};

// ============================================================================
// PASSKEY AUTHENTICATION (LOGIN) CEREMONY
// ============================================================================

const resolveHandleHintCredentials = async (
  db: AppDatabase,
  handle: string | undefined,
): Promise<{
  targetUserId: string | null;
  allowCredentials: Array<{ id: string; transports?: string[] }> | undefined;
}> => {
  if (!handle) {
    return { targetUserId: null, allowCredentials: undefined };
  }

  const userRows = await db
    .select({
      id: users.id,
      deletedAt: users.deletedAt,
      suspendedAt: users.suspendedAt,
    })
    .from(users)
    .where(eq(users.handle, handle.trim()))
    .limit(1);

  const targetUser = userRows[0];
  if (!targetUser || targetUser.deletedAt !== null || targetUser.suspendedAt !== null) {
    return { targetUserId: null, allowCredentials: undefined };
  }

  const creds = await db
    .select({
      credentialId: passkeyCredentials.credentialId,
      transports: passkeyCredentials.transports,
    })
    .from(passkeyCredentials)
    .where(eq(passkeyCredentials.userId, targetUser.id));

  if (creds.length === 0) {
    return { targetUserId: targetUser.id, allowCredentials: undefined };
  }

  return {
    targetUserId: targetUser.id,
    allowCredentials: creds.map((cred) => ({
      id: cred.credentialId.toString('base64url'),
      transports: cred.transports,
    })),
  };
};

/**
 * Generates WebAuthn authentication options (discoverable 1-tap login by default, or
 * filtered by `@handle` when provided) and persists a single-use challenge in `webauthn_challenges`.
 */
export const beginPasskeyAuthentication = async (
  db: AppDatabase,
  config: AppConfig,
  input: {
    handle?: string | undefined;
    now?: Date | undefined;
  } = {},
): Promise<{
  challengeId: string;
  options: PublicKeyCredentialRequestOptionsJSON;
}> => {
  const now = input.now ?? new Date();
  const { targetUserId, allowCredentials } = await resolveHandleHintCredentials(db, input.handle);

  const options = await generateAuthenticationOptions({
    rpID: config.webauthnRpId,
    userVerification: 'required',
    ...(allowCredentials ? { allowCredentials } : {}),
  });

  const challengeId = await storeWebauthnChallenge(db, {
    userId: targetUserId,
    base64UrlChallenge: options.challenge,
    purpose: 'authenticate',
    now,
  });

  return { challengeId, options };
};

const verifyAuthenticationAssertionSafely = async (params: {
  config: AppConfig;
  response: AuthenticationResponseJSON;
  expectedChallenge: string;
  storedCredential: typeof passkeyCredentials.$inferSelect;
}) => {
  try {
    // Pass counter: 0 to @simplewebauthn/server so we can inspect newCounter directly
    // and return a dedicated PASSKEY_COUNTER_ANOMALY error code on cloned authenticators.
    return await verifyAuthenticationResponse({
      response: params.response,
      expectedChallenge: params.expectedChallenge,
      expectedOrigin: params.config.allowedOrigins,
      expectedRPID: params.config.webauthnRpId,
      credential: {
        id: params.storedCredential.credentialId.toString('base64url'),
        publicKey: toUint8ArrayBuffer(params.storedCredential.publicKey),
        counter: 0,
        transports: params.storedCredential.transports,
      },
      requireUserVerification: true,
    });
  } catch {
    return null;
  }
};

/**
 * Atomically consumes the single-use authentication challenge, verifies the cryptographic
 * assertion and monotonic signature counter, updates `passkey_credentials`, and rotates into
 * a fresh opaque `__Host-session`.
 */
export const finishPasskeyAuthentication = async (
  db: AppDatabase,
  config: AppConfig,
  input: {
    challengeId: string;
    response: AuthenticationResponseJSON;
    userAgent?: string | undefined;
    now?: Date | undefined;
  },
): Promise<FinishPasskeyAuthenticationOutcome> => {
  const now = input.now ?? new Date();

  // 1. Atomically consume the single-use login challenge
  const challengeRecord = await consumeSingleUseChallenge(db, {
    challengeId: input.challengeId,
    purpose: 'authenticate',
    now,
  });

  if (!challengeRecord) {
    return {
      ok: false,
      status: 400,
      code: 'CHALLENGE_INVALID_OR_EXPIRED',
      error: 'Passkey login challenge is invalid or has expired.',
    };
  }

  // 2. Load stored passkey public key + owning user account
  const credentialIdBuf = Buffer.from(input.response.id, 'base64url');
  const rows = await db
    .select({ credential: passkeyCredentials, user: users })
    .from(passkeyCredentials)
    .innerJoin(users, eq(passkeyCredentials.userId, users.id))
    .where(eq(passkeyCredentials.credentialId, credentialIdBuf))
    .limit(1);

  const match = rows[0];
  if (!match) {
    return {
      ok: false,
      status: 401,
      code: 'PASSKEY_NOT_FOUND',
      error: 'Unrecognized passkey credential.',
    };
  }

  if (challengeRecord.userId !== null && challengeRecord.userId !== match.user.id) {
    return {
      ok: false,
      status: 401,
      code: 'PASSKEY_VERIFICATION_FAILED',
      error: 'Passkey does not match the requested account.',
    };
  }

  if (match.user.deletedAt !== null) {
    return {
      ok: false,
      status: 403,
      code: 'ACCOUNT_DELETED',
      error: 'This account is scheduled for deletion.',
    };
  }

  if (match.user.suspendedAt !== null) {
    return {
      ok: false,
      status: 403,
      code: 'ACCOUNT_SUSPENDED',
      error: 'This account has been suspended.',
    };
  }

  // 3. Verify cryptographic assertion signature & UV flag
  const verification = await verifyAuthenticationAssertionSafely({
    config,
    response: input.response,
    expectedChallenge: challengeRecord.challengeBytes.toString('base64url'),
    storedCredential: match.credential,
  });

  if (!verification?.verified) {
    return {
      ok: false,
      status: 401,
      code: 'PASSKEY_VERIFICATION_FAILED',
      error: 'Passkey signature verification failed.',
    };
  }

  // 4. Reject cloned authenticators with regressed signature counters
  const { newCounter } = verification.authenticationInfo;
  if (isSignatureCounterCloned(match.credential.signCount, newCounter)) {
    return {
      ok: false,
      status: 401,
      code: 'PASSKEY_COUNTER_ANOMALY',
      error: 'Passkey signature counter anomaly detected.',
    };
  }

  // 5. Update credential usage telemetry and issue fresh opaque `__Host-session`
  await db
    .update(passkeyCredentials)
    .set({ signCount: newCounter, lastUsedAt: now })
    .where(eq(passkeyCredentials.credentialId, credentialIdBuf));

  const session = await createOpaqueSession(db, config, {
    userId: match.user.id,
    userAgent: input.userAgent,
    now,
  });

  return {
    ok: true,
    user: toAuthenticatedUserView(match.user),
    session,
  };
};

// ============================================================================
// PASSKEY MANAGEMENT & CLEANUP
// ============================================================================

export const listUserPasskeys = async (
  db: AppDatabase,
  userId: string,
): Promise<PasskeySummaryView[]> => {
  const rows = await db
    .select()
    .from(passkeyCredentials)
    .where(eq(passkeyCredentials.userId, userId))
    .orderBy(desc(passkeyCredentials.createdAt));

  return rows.map(toPasskeySummaryView);
};

export const deleteUserPasskey = async (
  db: AppDatabase,
  userId: string,
  credentialIdBase64Url: string,
): Promise<boolean> => {
  if (!BASE64URL_PATTERN.test(credentialIdBase64Url)) {
    return false;
  }

  const credentialIdBuf = Buffer.from(credentialIdBase64Url, 'base64url');
  const deleted = await db
    .delete(passkeyCredentials)
    .where(
      and(
        eq(passkeyCredentials.credentialId, credentialIdBuf),
        eq(passkeyCredentials.userId, userId),
      ),
    )
    .returning({ userId: passkeyCredentials.userId });

  return deleted.length > 0;
};

export const purgeExpiredWebauthnChallenges = async (
  db: AppDatabase,
  now: Date = new Date(),
): Promise<number> => {
  const deleted = await db
    .delete(webauthnChallenges)
    .where(lt(webauthnChallenges.expiresAt, now))
    .returning({ challengeId: webauthnChallenges.challengeId });

  return deleted.length;
};
