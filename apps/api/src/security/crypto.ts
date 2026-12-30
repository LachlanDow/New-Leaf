import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  randomBytes,
  randomInt,
  timingSafeEqual,
} from 'node:crypto';

const EMAIL_CIPHER_VERSION = 0x01;
const AES_GCM_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const MIN_CIPHER_ENVELOPE_BYTES = 1 + AES_GCM_IV_BYTES + AES_GCM_TAG_BYTES + 1;
const EMAIL_AAD = Buffer.from('newleaf:user:email:v1', 'utf8');

const OPAQUE_TOKEN_BYTES = 32;
const KEY_32_BYTES = 32;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

const assert32ByteKey = (key: Buffer, keyLabel: string): void => {
  if (key.byteLength !== KEY_32_BYTES) {
    throw new Error(`${keyLabel} must be exactly 32 bytes.`);
  }
};

const isWellFormedBase64UrlToken = (token: string | undefined): token is string =>
  Boolean(token && token.length <= 128 && BASE64URL_PATTERN.test(token));

/**
 * Canonicalizes an email address before blind-indexing or AES-256-GCM encryption.
 */
export const normalizeEmail = (rawEmail: string): string => rawEmail.trim().toLowerCase();

/**
 * Computes the deterministic 32-byte HMAC-SHA256 blind index (`users.email_hash` & `email_otps.email_hash`)
 * using a dedicated `EMAIL_BLIND_INDEX_KEY` separate from `EMAIL_ENCRYPTION_KEY`.
 */
export const computeEmailBlindIndex = (normalizedEmail: string, blindIndexKey: Buffer): Buffer => {
  assert32ByteKey(blindIndexKey, 'EMAIL_BLIND_INDEX_KEY');
  return createHmac('sha256', blindIndexKey).update(normalizedEmail, 'utf8').digest();
};

/**
 * Encrypts a normalized email address with AES-256-GCM using a fresh 96-bit random IV.
 * Envelope layout: `[version 0x01 (1B) || iv (12B) || authTag (16B) || ciphertext]`.
 */
export const encryptEmail = (normalizedEmail: string, encryptionKey: Buffer): Buffer => {
  assert32ByteKey(encryptionKey, 'EMAIL_ENCRYPTION_KEY');

  const iv = randomBytes(AES_GCM_IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', encryptionKey, iv, {
    authTagLength: AES_GCM_TAG_BYTES,
  });
  cipher.setAAD(EMAIL_AAD);

  const ciphertext = Buffer.concat([cipher.update(normalizedEmail, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const versionHeader = Buffer.from([EMAIL_CIPHER_VERSION]);

  return Buffer.concat([versionHeader, iv, authTag, ciphertext]);
};

const unpackEmailCipherEnvelope = (
  envelope: Buffer,
): { iv: Buffer; authTag: Buffer; ciphertext: Buffer } => {
  if (envelope.byteLength < MIN_CIPHER_ENVELOPE_BYTES) {
    throw new Error('Malformed email ciphertext envelope.');
  }

  const version = envelope[0];
  if (version !== EMAIL_CIPHER_VERSION) {
    throw new Error(`Unsupported email ciphertext version: ${String(version)}`);
  }

  const ivStart = 1;
  const tagStart = ivStart + AES_GCM_IV_BYTES;
  const ciphertextStart = tagStart + AES_GCM_TAG_BYTES;

  return {
    iv: envelope.subarray(ivStart, tagStart),
    authTag: envelope.subarray(tagStart, ciphertextStart),
    ciphertext: envelope.subarray(ciphertextStart),
  };
};

/**
 * Decrypts and authenticates a versioned AES-256-GCM email ciphertext envelope.
 */
export const decryptEmail = (cipherEnvelope: Buffer, encryptionKey: Buffer): string => {
  assert32ByteKey(encryptionKey, 'EMAIL_ENCRYPTION_KEY');

  const { iv, authTag, ciphertext } = unpackEmailCipherEnvelope(cipherEnvelope);
  const decipher = createDecipheriv('aes-256-gcm', encryptionKey, iv, {
    authTagLength: AES_GCM_TAG_BYTES,
  });
  decipher.setAAD(EMAIL_AAD);
  decipher.setAuthTag(authTag);

  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return plaintext.toString('utf8');
};

/**
 * Generates a uniform CSPRNG 6-digit numeric OTP (`000000`–`999999`).
 */
export const generateOtpCode = (): string => randomInt(0, 1_000_000).toString().padStart(6, '0');

/**
 * Computes an email-bound HMAC-SHA256 hash of a 6-digit OTP code.
 * Binding `emailHash` into the HMAC input prevents cross-account code correlation.
 */
export const hashOtpCode = (code: string, emailHash: Buffer, otpPepper: Buffer): Buffer => {
  assert32ByteKey(otpPepper, 'OTP_PEPPER');
  return createHmac('sha256', otpPepper)
    .update(emailHash)
    .update(':', 'utf8')
    .update(code, 'utf8')
    .digest();
};

/**
 * Constant-time Buffer comparison resistant to timing side-channels.
 */
export const constantTimeBufferEqual = (left: Buffer, right: Buffer): boolean => {
  if (left.byteLength !== right.byteLength) {
    return false;
  }
  return timingSafeEqual(left, right);
};

/**
 * Generates a 256-bit CSPRNG opaque token encoded as URL-safe base64url.
 */
export const generateOpaqueToken = (
  byteLength: number = OPAQUE_TOKEN_BYTES,
): { rawToken: string; rawBytes: Buffer } => {
  const rawBytes = randomBytes(byteLength);
  return {
    rawToken: rawBytes.toString('base64url'),
    rawBytes,
  };
};

/**
 * Validates and hashes an opaque `__Host-session` cookie token into the 32-byte DB primary key.
 * Returns `null` if the cookie string is malformed or has an invalid byte length.
 */
export const hashSessionToken = (rawToken: string, sessionPepper: Buffer): Buffer | null => {
  if (!isWellFormedBase64UrlToken(rawToken)) {
    return null;
  }

  const decodedBytes = Buffer.from(rawToken, 'base64url');
  if (decodedBytes.byteLength !== OPAQUE_TOKEN_BYTES) {
    return null;
  }

  return createHmac('sha256', sessionPepper).update(decodedBytes).digest();
};

/**
 * Encodes a per-session 32-byte `csrf_secret` for delivery to the authenticated client.
 */
export const encodeCsrfToken = (csrfSecret: Buffer): string => csrfSecret.toString('base64url');

/**
 * Verifies an `X-CSRF-Token` header value against the session's `csrf_secret` in constant time.
 */
export const verifyCsrfToken = (
  providedHeader: string | undefined,
  csrfSecret: Buffer,
): boolean => {
  if (!isWellFormedBase64UrlToken(providedHeader)) {
    return false;
  }
  const providedBytes = Buffer.from(providedHeader, 'base64url');
  return constantTimeBufferEqual(providedBytes, csrfSecret);
};

/**
 * Hashes a client IP address with a daily rotating UTC date salt (`PLAN.md` Section 6)
 * so raw user IPs are never stored in `rate_limit_counters`.
 */
export const hashIpForRateLimit = (
  ipAddress: string,
  sessionPepper: Buffer,
  now: Date = new Date(),
): string => {
  const utcDay = now.toISOString().slice(0, 10); // YYYY-MM-DD
  return createHmac('sha256', sessionPepper)
    .update(`ratelimit-ip:${utcDay}:${ipAddress.trim()}`, 'utf8')
    .digest()
    .subarray(0, 16)
    .toString('hex');
};

/**
 * Converts a standard UUID string into a 16-byte `Uint8Array<ArrayBuffer>`
 * suitable for WebAuthn `user.id` (`@simplewebauthn/server`).
 */
export const uuidToBytes = (uuid: string): Uint8Array<ArrayBuffer> => {
  const rawBuffer = Buffer.from(uuid.replace(/-/g, ''), 'hex');
  const copiedBytes = new Uint8Array(new ArrayBuffer(rawBuffer.byteLength));
  copiedBytes.set(rawBuffer);
  return copiedBytes;
};
