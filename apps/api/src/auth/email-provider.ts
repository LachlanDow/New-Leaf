import { createHash, createHmac, randomUUID } from 'node:crypto';
import type { AppConfig, EmailProviderKind } from '../config.js';

export interface SendOtpEmailInput {
  to: string;
  code: string;
  expiresInMinutes: number;
}

export interface SendOtpEmailResult {
  messageId: string;
}

export interface EmailProvider {
  readonly name: EmailProviderKind;
  sendOtpEmail: (input: SendOtpEmailInput) => Promise<SendOtpEmailResult>;
}

export interface ConsoleEmailProvider extends EmailProvider {
  readonly name: 'console';
  getLastCodeFor: (email: string) => string | undefined;
}

const formatOtpSubject = (code: string): string => `${code} is your New Leaf verification code`;

/**
 * Plain-text OTP body with zero clickable URLs so mobile users stay inside their installed PWA
 * and are never trained to click links in login emails.
 */
const formatOtpPlainText = (input: SendOtpEmailInput): string =>
  [
    `Your New Leaf verification code is: ${input.code}`,
    '',
    `This 6-digit code expires in ${String(input.expiresInMinutes)} minutes.`,
    'Enter it directly inside the New Leaf app. Never share this code with anyone.',
  ].join('\n');

const redactEmailForLog = (email: string): string => {
  const [localPart, domain] = email.split('@');
  if (!localPart || !domain) return '[redacted]';

  const visiblePrefix = localPart.slice(0, Math.min(2, localPart.length));
  return `${visiblePrefix}***@${domain}`;
};

/**
 * 1. CONSOLE ADAPTER — Local development & automated integration test capture.
 * Refuses execution in `NODE_ENV === 'production'`.
 */
export const createConsoleEmailProvider = (
  options: {
    nodeEnv?: 'development' | 'test' | 'production';
    silent?: boolean;
  } = {},
): ConsoleEmailProvider => {
  const nodeEnv = options.nodeEnv ?? 'development';
  const silent = options.silent ?? nodeEnv === 'test';
  const recentMessages: Array<SendOtpEmailInput & { messageId: string }> = [];

  const sendOtpEmail = async (input: SendOtpEmailInput): Promise<SendOtpEmailResult> => {
    if (nodeEnv === 'production') {
      throw new Error('Console email provider cannot be used in production.');
    }

    const messageId = `console-${randomUUID()}`;
    recentMessages.push({ ...input, messageId });
    if (recentMessages.length > 50) {
      recentMessages.shift();
    }

    if (!silent) {
      console.info(
        JSON.stringify({
          level: 'info',
          msg: 'dev_console_otp_dispatched',
          to: redactEmailForLog(input.to),
          code: input.code,
          expiresInMinutes: input.expiresInMinutes,
          messageId,
        }),
      );
    }

    return { messageId };
  };

  const getLastCodeFor = (email: string): string | undefined => {
    const targetEmail = email.trim().toLowerCase();
    for (let index = recentMessages.length - 1; index >= 0; index -= 1) {
      const entry = recentMessages[index];
      if (entry && entry.to.trim().toLowerCase() === targetEmail) {
        return entry.code;
      }
    }
    return undefined;
  };

  return {
    name: 'console',
    sendOtpEmail,
    getLastCodeFor,
  };
};

/**
 * 2. RESEND ADAPTER — Zero-SDK Fetch client for Resend Free Tier (`3,000/mo`, `PLAN.md` D-21).
 */
export const createResendEmailProvider = (options: {
  apiKey: string;
  from: string;
  fetchImpl?: typeof globalThis.fetch;
  endpoint?: string;
}): EmailProvider => {
  if (!options.apiKey) {
    throw new Error('RESEND_API_KEY is required when EMAIL_PROVIDER=resend.');
  }

  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const endpoint = options.endpoint ?? 'https://api.resend.com/emails';

  const sendOtpEmail = async (input: SendOtpEmailInput): Promise<SendOtpEmailResult> => {
    const response = await fetchImpl(endpoint, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${options.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: options.from,
        to: [input.to],
        subject: formatOtpSubject(input.code),
        text: formatOtpPlainText(input),
      }),
      signal: AbortSignal.timeout(8_000),
    });

    if (!response.ok) {
      throw new Error(`Resend API error: HTTP ${String(response.status)}`);
    }

    const payload = (await response.json()) as { id?: unknown };
    if (typeof payload.id !== 'string' || payload.id.length === 0) {
      throw new Error('Resend API response missing message id.');
    }

    return { messageId: payload.id };
  };

  return {
    name: 'resend',
    sendOtpEmail,
  };
};

// ============================================================================
// AWS SES V2 SIGNATURE VERSION 4 (`AWS4-HMAC-SHA256`) HELPERS
// ============================================================================

const sha256Hex = (content: string): string =>
  createHash('sha256').update(content, 'utf8').digest('hex');

const hmacSha256 = (key: Buffer | string, data: string): Buffer =>
  createHmac('sha256', key).update(data, 'utf8').digest();

const formatAmzTimestamp = (date: Date): { amzDate: string; dateStamp: string } => {
  const amzDate = date.toISOString().replace(/[:-]|\.\d{3}/g, ''); // YYYYMMDDTHHMMSSZ
  const dateStamp = amzDate.slice(0, 8); // YYYYMMDD
  return { amzDate, dateStamp };
};

const deriveAwsSigV4SigningKey = (
  secretAccessKey: string,
  dateStamp: string,
  region: string,
  service: string,
): Buffer => {
  const dateKey = hmacSha256(`AWS4${secretAccessKey}`, dateStamp);
  const regionKey = hmacSha256(dateKey, region);
  const serviceKey = hmacSha256(regionKey, service);
  return hmacSha256(serviceKey, 'aws4_request');
};

const buildSortedCanonicalHeaders = (
  host: string,
  payloadHash: string,
  amzDate: string,
  sessionToken: string | undefined,
): { canonicalHeaders: string; signedHeaders: string } => {
  const headerPairs: Array<[string, string]> = [
    ['content-type', 'application/json'],
    ['host', host],
    ['x-amz-content-sha256', payloadHash],
    ['x-amz-date', amzDate],
  ];

  if (sessionToken) {
    headerPairs.push(['x-amz-security-token', sessionToken]);
  }

  headerPairs.sort(([left], [right]) => left.localeCompare(right));

  const canonicalHeaders = headerPairs.map(([name, value]) => `${name}:${value.trim()}\n`).join('');
  const signedHeaders = headerPairs.map(([name]) => name).join(';');

  return { canonicalHeaders, signedHeaders };
};

export interface AwsSigV4SignedRequest {
  url: string;
  headers: Record<string, string>;
  body: string;
}

/**
 * Pure `node:crypto` AWS Signature Version 4 (`AWS4-HMAC-SHA256`) signer for AWS SES v2.
 * Eliminates ~95 transitive `@aws-sdk/*` packages while supporting high-volume failover.
 */
export const signSesV2OutboundRequest = (options: {
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string | undefined;
  bodyObj: Record<string, unknown>;
  now?: Date | undefined;
}): AwsSigV4SignedRequest => {
  const service = 'ses';
  const host = `email.${options.region}.amazonaws.com`;
  const canonicalUri = '/v2/email/outbound-emails';
  const url = `https://${host}${canonicalUri}`;

  const body = JSON.stringify(options.bodyObj);
  const payloadHash = sha256Hex(body);
  const { amzDate, dateStamp } = formatAmzTimestamp(options.now ?? new Date());

  const { canonicalHeaders, signedHeaders } = buildSortedCanonicalHeaders(
    host,
    payloadHash,
    amzDate,
    options.sessionToken,
  );

  const canonicalRequest = [
    'POST',
    canonicalUri,
    '',
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${options.region}/${service}/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const signingKey = deriveAwsSigV4SigningKey(
    options.secretAccessKey,
    dateStamp,
    options.region,
    service,
  );
  const signature = hmacSha256(signingKey, stringToSign).toString('hex');

  const authorization =
    `AWS4-HMAC-SHA256 Credential=${options.accessKeyId}/${credentialScope}, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Amz-Content-Sha256': payloadHash,
    'X-Amz-Date': amzDate,
    Authorization: authorization,
  };

  if (options.sessionToken) {
    headers['X-Amz-Security-Token'] = options.sessionToken;
  }

  return { url, headers, body };
};

const buildSesV2EmailPayload = (
  from: string,
  input: SendOtpEmailInput,
): Record<string, unknown> => ({
  FromEmailAddress: from,
  Destination: { ToAddresses: [input.to] },
  Content: {
    Simple: {
      Subject: { Data: formatOtpSubject(input.code), Charset: 'UTF-8' },
      Body: { Text: { Data: formatOtpPlainText(input), Charset: 'UTF-8' } },
    },
  },
});

/**
 * 3. AWS SES V2 ADAPTER — High-volume `$0.10/1,000` email failover via `EMAIL_PROVIDER=ses`.
 */
export const createSesEmailProvider = (options: {
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string | undefined;
  from: string;
  fetchImpl?: typeof globalThis.fetch;
  clock?: () => Date;
}): EmailProvider => {
  if (!options.region || !options.accessKeyId || !options.secretAccessKey) {
    throw new Error(
      'AWS_REGION, AWS_ACCESS_KEY_ID, and AWS_SECRET_ACCESS_KEY are required when EMAIL_PROVIDER=ses.',
    );
  }

  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const clock = options.clock ?? (() => new Date());

  const sendOtpEmail = async (input: SendOtpEmailInput): Promise<SendOtpEmailResult> => {
    const signedRequest = signSesV2OutboundRequest({
      region: options.region,
      accessKeyId: options.accessKeyId,
      secretAccessKey: options.secretAccessKey,
      sessionToken: options.sessionToken,
      now: clock(),
      bodyObj: buildSesV2EmailPayload(options.from, input),
    });

    const response = await fetchImpl(signedRequest.url, {
      method: 'POST',
      headers: signedRequest.headers,
      body: signedRequest.body,
      signal: AbortSignal.timeout(8_000),
    });

    if (!response.ok) {
      throw new Error(`AWS SES v2 API error: HTTP ${String(response.status)}`);
    }

    const payload = (await response.json()) as { MessageId?: unknown };
    if (typeof payload.MessageId !== 'string' || payload.MessageId.length === 0) {
      throw new Error('AWS SES v2 response missing MessageId.');
    }

    return { messageId: payload.MessageId };
  };

  return {
    name: 'ses',
    sendOtpEmail,
  };
};

export const createEmailProvider = (
  config: AppConfig,
  fetchImpl?: typeof globalThis.fetch,
): EmailProvider => {
  if (config.emailProvider === 'console') {
    return createConsoleEmailProvider({ nodeEnv: config.nodeEnv });
  }

  if (config.emailProvider === 'resend') {
    return createResendEmailProvider({
      apiKey: config.resendApiKey,
      from: config.emailFrom,
      ...(fetchImpl ? { fetchImpl } : {}),
    });
  }

  return createSesEmailProvider({
    region: config.awsRegion,
    accessKeyId: config.awsAccessKeyId,
    secretAccessKey: config.awsSecretAccessKey,
    sessionToken: config.awsSessionToken,
    from: config.emailFrom,
    ...(fetchImpl ? { fetchImpl } : {}),
  });
};
