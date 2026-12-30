import { ensureEnvLoaded } from './db/client.js';

export type nodeEnvMode = 'development' | 'test' | 'production';
export type EmailProviderKind = 'console' | 'resend' | 'ses';

export interface AppConfig {
  nodeEnv: nodeEnvMode;
  appOrigin: string;
  apiOrigin: string;
  allowedOrigins: string[];
  sessionPepper: Buffer;
  emailEncryptionKey: Buffer;
  emailBlindIndexKey: Buffer;
  otpPepper: Buffer;
  webauthnRpId: string;
  webauthnRpName: string;
  turnstileSecretKey: string;
  emailProvider: EmailProviderKind;
  emailFrom: string;
  resendApiKey: string;
  awsRegion: string;
  awsAccessKeyId: string;
  awsSecretAccessKey: string;
  awsSessionToken: string | undefined;
  moderationBlocklistTerms: string[];
  moderationReservedHandles: string[];
  disposableEmailDomains: string[];
}

const DEFAULT_DEV_HEX = {
  sessionPepper: 'a1'.repeat(32),
  emailEncryptionKey: 'b2'.repeat(32),
  emailBlindIndexKey: 'c3'.repeat(32),
  otpPepper: 'd4'.repeat(32),
} as const;

const ALL_ZERO_32_BYTES_HEX = '00'.repeat(32);
const HEX_32_BYTES_REGEX = /^[0-9a-fA-F]{64}$/;

const resolveNodeEnv = (rawEnv: string | undefined): nodeEnvMode => {
  if (rawEnv === 'production' || rawEnv === 'test') {
    return rawEnv;
  }
  return 'development';
};

const stripTrailingSlashes = (url: string): string => url.replace(/\/+$/, '');

const parseCsvList = (rawValue: string | undefined): string[] => {
  if (!rawValue) return [];
  return rawValue
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter((item) => item.length > 0);
};

const parse32ByteHexKey = (
  rawValue: string | undefined,
  envName: string,
  nodeEnv: nodeEnvMode,
  devFallbackHex: string,
): Buffer => {
  const trimmed = rawValue?.trim();
  const fallback = nodeEnv === 'production' ? undefined : devFallbackHex;
  const effectiveHex = trimmed && trimmed.length > 0 ? trimmed : fallback;

  if (!effectiveHex || !HEX_32_BYTES_REGEX.test(effectiveHex)) {
    throw new Error(`${envName} must be a 64-character hex string (32 random bytes).`);
  }

  const isPlaceholderZeroKey = effectiveHex.toLowerCase() === ALL_ZERO_32_BYTES_HEX;
  if (nodeEnv === 'production' && isPlaceholderZeroKey) {
    throw new Error(`${envName} cannot use the all-zero placeholder value in production.`);
  }

  return Buffer.from(effectiveHex, 'hex');
};

const parseEmailProviderKind = (
  rawProvider: string | undefined,
  nodeEnv: nodeEnvMode,
): EmailProviderKind => {
  const provider = (rawProvider ?? 'console').trim().toLowerCase();

  if (provider !== 'console' && provider !== 'resend' && provider !== 'ses') {
    throw new Error(`Unsupported EMAIL_PROVIDER: ${provider}`);
  }

  if (nodeEnv === 'production' && provider === 'console') {
    throw new Error('EMAIL_PROVIDER=console is forbidden in production.');
  }

  return provider;
};

const resolveTurnstileSecret = (rawSecret: string | undefined, nodeEnv: nodeEnvMode): string => {
  const cloudflareLocalTestSecret = '1x0000000000000000000000000000000AA';
  const fallback = nodeEnv === 'production' ? '' : cloudflareLocalTestSecret;
  const secret = rawSecret?.trim() || fallback;

  if (nodeEnv === 'production' && secret.length === 0) {
    throw new Error('TURNSTILE_SECRET_KEY is required in production.');
  }

  return secret;
};

export const loadConfig = (env: NodeJS.ProcessEnv = process.env): AppConfig => {
  ensureEnvLoaded();

  const nodeEnv = resolveNodeEnv(env.NODE_ENV);
  const appOrigin = stripTrailingSlashes(env.APP_ORIGIN ?? 'http://localhost:5173');
  const apiOrigin = stripTrailingSlashes(env.API_ORIGIN ?? 'http://localhost:8787');
  const allowedOrigins = Array.from(new Set([appOrigin, apiOrigin]));

  return {
    nodeEnv,
    appOrigin,
    apiOrigin,
    allowedOrigins,
    sessionPepper: parse32ByteHexKey(
      env.SESSION_PEPPER,
      'SESSION_PEPPER',
      nodeEnv,
      DEFAULT_DEV_HEX.sessionPepper,
    ),
    emailEncryptionKey: parse32ByteHexKey(
      env.EMAIL_ENCRYPTION_KEY,
      'EMAIL_ENCRYPTION_KEY',
      nodeEnv,
      DEFAULT_DEV_HEX.emailEncryptionKey,
    ),
    emailBlindIndexKey: parse32ByteHexKey(
      env.EMAIL_BLIND_INDEX_KEY,
      'EMAIL_BLIND_INDEX_KEY',
      nodeEnv,
      DEFAULT_DEV_HEX.emailBlindIndexKey,
    ),
    otpPepper: parse32ByteHexKey(env.OTP_PEPPER, 'OTP_PEPPER', nodeEnv, DEFAULT_DEV_HEX.otpPepper),
    webauthnRpId: env.WEBAUTHN_RP_ID?.trim() || 'localhost',
    webauthnRpName: env.WEBAUTHN_RP_NAME?.trim() || 'New Leaf',
    turnstileSecretKey: resolveTurnstileSecret(env.TURNSTILE_SECRET_KEY, nodeEnv),
    emailProvider: parseEmailProviderKind(env.EMAIL_PROVIDER, nodeEnv),
    emailFrom: env.EMAIL_FROM?.trim() || 'login@example.com',
    resendApiKey: env.RESEND_API_KEY?.trim() || '',
    awsRegion: env.AWS_REGION?.trim() || 'us-east-1',
    awsAccessKeyId: env.AWS_ACCESS_KEY_ID?.trim() || '',
    awsSecretAccessKey: env.AWS_SECRET_ACCESS_KEY?.trim() || '',
    awsSessionToken: env.AWS_SESSION_TOKEN?.trim() || undefined,
    moderationBlocklistTerms: parseCsvList(env.MODERATION_BLOCKLIST_TERMS),
    moderationReservedHandles: parseCsvList(env.MODERATION_RESERVED_HANDLES),
    disposableEmailDomains: parseCsvList(env.DISPOSABLE_EMAIL_DOMAINS),
  };
};
