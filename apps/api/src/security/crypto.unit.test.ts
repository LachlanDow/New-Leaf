import { describe, expect, it } from 'vitest';
import { loadConfig } from '../config.js';
import {
  computeEmailBlindIndex,
  decryptEmail,
  encodeCsrfToken,
  encryptEmail,
  generateOpaqueToken,
  generateOtpCode,
  hashIpForRateLimit,
  hashOtpCode,
  hashSessionToken,
  normalizeEmail,
  verifyCsrfToken,
} from './crypto.js';

describe('@newleaf/api — Cryptographic Primitives & Config Hardening', () => {
  const encKey = Buffer.from('11'.repeat(32), 'hex');
  const blindKey = Buffer.from('22'.repeat(32), 'hex');
  const otpPepper = Buffer.from('33'.repeat(32), 'hex');
  const sessionPepper = Buffer.from('44'.repeat(32), 'hex');

  it('encrypts emails with AES-256-GCM using distinct random IVs and detects any byte tampering', () => {
    const email = normalizeEmail('  Alice.Smith@Example.COM ');
    expect(email).toBe('alice.smith@example.com');

    const cipher1 = encryptEmail(email, encKey);
    const cipher2 = encryptEmail(email, encKey);

    // Distinct random 96-bit IVs -> non-deterministic ciphertexts
    expect(cipher1.equals(cipher2)).toBe(false);
    // Plaintext email never appears inside ciphertext envelope
    expect(cipher1.toString('utf8')).not.toContain('alice');

    expect(decryptEmail(cipher1, encKey)).toBe('alice.smith@example.com');
    expect(decryptEmail(cipher2, encKey)).toBe('alice.smith@example.com');

    // Wrong key fails GCM authentication
    const wrongKey = Buffer.from('99'.repeat(32), 'hex');
    expect(() => decryptEmail(cipher1, wrongKey)).toThrow();

    // Flipping 1 bit in authTag or ciphertext fails GCM authentication
    const tampered = Buffer.from(cipher1);
    tampered[tampered.byteLength - 1] = (tampered[tampered.byteLength - 1] ?? 0) ^ 0xff;
    expect(() => decryptEmail(tampered, encKey)).toThrow();

    // Flipping version byte fails immediately
    const wrongVersion = Buffer.from(cipher1);
    wrongVersion[0] = 0x02;
    expect(() => decryptEmail(wrongVersion, encKey)).toThrow(/version/i);
  });

  it('computes deterministic HMAC-SHA256 blind indexes and binds OTP hashes to email_hash', () => {
    const aliceHash = computeEmailBlindIndex('alice@example.com', blindKey);
    const aliceHashAgain = computeEmailBlindIndex('alice@example.com', blindKey);
    const bobHash = computeEmailBlindIndex('bob@example.com', blindKey);

    expect(aliceHash.byteLength).toBe(32);
    expect(aliceHash.equals(aliceHashAgain)).toBe(true);
    expect(aliceHash.equals(bobHash)).toBe(false);

    const code = generateOtpCode();
    expect(code).toMatch(/^\d{6}$/);

    // Identical 6-digit OTP bound to two different email blind indexes yields distinct hashes
    const aliceOtpHash = hashOtpCode(code, aliceHash, otpPepper);
    const bobOtpHash = hashOtpCode(code, bobHash, otpPepper);
    expect(aliceOtpHash.equals(bobOtpHash)).toBe(false);
  });

  it('validates opaque session tokens, CSRF tokens, and daily-rotating IP hashes', () => {
    const { rawToken } = generateOpaqueToken(32);
    const hashed = hashSessionToken(rawToken, sessionPepper);
    expect(hashed).not.toBeNull();
    expect(hashed?.byteLength).toBe(32);

    // Rejects malformed or truncated session cookies before hitting Postgres
    expect(hashSessionToken('not-valid-base64-length', sessionPepper)).toBeNull();
    expect(hashSessionToken('bad$chars!', sessionPepper)).toBeNull();

    const { rawBytes: csrfSecret } = generateOpaqueToken(32);
    const csrfToken = encodeCsrfToken(csrfSecret);
    expect(verifyCsrfToken(csrfToken, csrfSecret)).toBe(true);
    expect(verifyCsrfToken(undefined, csrfSecret)).toBe(false);
    expect(verifyCsrfToken(`${csrfToken}x`, csrfSecret)).toBe(false);

    // Daily UTC salt rotates IP hashes across calendar days
    const day1 = hashIpForRateLimit(
      '203.0.113.42',
      sessionPepper,
      new Date('2026-12-27T23:59:59Z'),
    );
    const day2 = hashIpForRateLimit(
      '203.0.113.42',
      sessionPepper,
      new Date('2026-12-28T00:00:01Z'),
    );
    expect(day1).not.toBe(day2);
  });

  it('forbids placeholder zero keys and console email provider in production config', () => {
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        SESSION_PEPPER: '00'.repeat(32),
        EMAIL_ENCRYPTION_KEY: '11'.repeat(32),
        EMAIL_BLIND_INDEX_KEY: '22'.repeat(32),
        OTP_PEPPER: '33'.repeat(32),
        TURNSTILE_SECRET_KEY: 'real-secret',
        EMAIL_PROVIDER: 'resend',
        RESEND_API_KEY: 're_123',
      }),
    ).toThrow(/SESSION_PEPPER/);

    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        SESSION_PEPPER: '11'.repeat(32),
        EMAIL_ENCRYPTION_KEY: '22'.repeat(32),
        EMAIL_BLIND_INDEX_KEY: '33'.repeat(32),
        OTP_PEPPER: '44'.repeat(32),
        TURNSTILE_SECRET_KEY: 'real-secret',
        EMAIL_PROVIDER: 'console',
      }),
    ).toThrow(/EMAIL_PROVIDER=console/);
  });
});
