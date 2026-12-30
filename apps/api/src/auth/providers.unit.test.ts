import { describe, expect, it } from 'vitest';
import {
  createConsoleEmailProvider,
  createResendEmailProvider,
  createSesEmailProvider,
  signSesV2OutboundRequest,
} from './email-provider.js';
import { createCloudflareTurnstileVerifier } from './turnstile.js';

describe('@newleaf/api — Turnstile Verifier & EmailProvider Adapters (console, resend, ses)', () => {
  it('verifies Cloudflare Turnstile tokens via siteverify and handles failures cleanly', async () => {
    let capturedBody = '';
    const okFetch: typeof globalThis.fetch = async (_input, init) => {
      capturedBody = String(init?.body ?? '');
      return new Response(JSON.stringify({ success: true, 'error-codes': [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const verifier = createCloudflareTurnstileVerifier({
      secretKey: 'turnstile-test-secret',
      fetchImpl: okFetch,
    });

    const okResult = await verifier.verify({
      token: 'cf-token-xyz',
      remoteIp: '198.51.100.10',
    });
    expect(okResult).toEqual({ success: true, errorCodes: [] });
    expect(capturedBody).toContain('secret=turnstile-test-secret');
    expect(capturedBody).toContain('response=cf-token-xyz');
    expect(capturedBody).toContain('remoteip=198.51.100.10');

    const failVerifier = createCloudflareTurnstileVerifier({
      secretKey: 'turnstile-test-secret',
      fetchImpl: async () =>
        new Response(JSON.stringify({ success: false, 'error-codes': ['timeout-or-duplicate'] }), {
          status: 200,
        }),
    });
    const failResult = await failVerifier.verify({ token: 'expired-token' });
    expect(failResult).toEqual({
      success: false,
      errorCodes: ['timeout-or-duplicate'],
    });
  });

  it('supports createConsoleEmailProvider in dev/test and blocks it in production', async () => {
    const devProvider = createConsoleEmailProvider({ nodeEnv: 'test', silent: true });
    const res = await devProvider.sendOtpEmail({
      to: 'User@Example.com',
      code: '482910',
      expiresInMinutes: 10,
    });
    expect(res.messageId).toMatch(/^console-/);
    expect(devProvider.getLastCodeFor('user@example.com')).toBe('482910');

    const prodProvider = createConsoleEmailProvider({ nodeEnv: 'production', silent: true });
    await expect(
      prodProvider.sendOtpEmail({
        to: 'user@example.com',
        code: '123456',
        expiresInMinutes: 10,
      }),
    ).rejects.toThrow(/production/);
  });

  it('dispatches plain-text link-free 6-digit OTP emails via createResendEmailProvider', async () => {
    let capturedAuth = '';
    let capturedJson: Record<string, unknown> = {};

    const resend = createResendEmailProvider({
      apiKey: 're_test_key_999',
      from: 'login@newleaf.example',
      fetchImpl: async (_url, init) => {
        const headers = init?.headers as Record<string, string>;
        capturedAuth = headers.Authorization ?? '';
        capturedJson = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return new Response(JSON.stringify({ id: 're_msg_001' }), { status: 200 });
      },
    });

    const out = await resend.sendOtpEmail({
      to: 'reader@example.com',
      code: '739204',
      expiresInMinutes: 10,
    });

    expect(out.messageId).toBe('re_msg_001');
    expect(capturedAuth).toBe('Bearer re_test_key_999');
    expect(capturedJson.from).toBe('login@newleaf.example');
    expect(capturedJson.to).toEqual(['reader@example.com']);
    expect(String(capturedJson.subject)).toContain('739204');
    expect(String(capturedJson.text)).toContain('739204');
    expect(String(capturedJson.text)).not.toMatch(/https?:\/\//i);
  });

  it('signs AWS SES v2 requests with deterministic AWS4-HMAC-SHA256 SigV4 and sends OTP emails', async () => {
    const fixedDate = new Date('2026-12-28T15:30:45.000Z');
    const signed = signSesV2OutboundRequest({
      region: 'us-east-1',
      accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
      secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
      sessionToken: 'AQoDYXdzEJr...STS',
      now: fixedDate,
      bodyObj: { hello: 'world' },
    });

    expect(signed.url).toBe('https://email.us-east-1.amazonaws.com/v2/email/outbound-emails');
    expect(signed.headers['X-Amz-Date']).toBe('20261228T153045Z');
    expect(signed.headers['X-Amz-Security-Token']).toBe('AQoDYXdzEJr...STS');
    expect(signed.headers.Authorization).toContain(
      'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261228/us-east-1/ses/aws4_request',
    );
    expect(signed.headers.Authorization).toContain(
      'SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token',
    );
    expect(signed.headers.Authorization).toMatch(/Signature=[0-9a-f]{64}$/);

    let sesUrl = '';
    let sesPayload: Record<string, unknown> = {};
    const ses = createSesEmailProvider({
      region: 'eu-west-1',
      accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
      secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
      from: 'login@newleaf.example',
      clock: () => fixedDate,
      fetchImpl: async (url, init) => {
        sesUrl = String(url);
        sesPayload = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return new Response(JSON.stringify({ MessageId: 'ses-msg-42' }), { status: 200 });
      },
    });

    const result = await ses.sendOtpEmail({
      to: 'eu-user@example.com',
      code: '901234',
      expiresInMinutes: 10,
    });

    expect(result.messageId).toBe('ses-msg-42');
    expect(sesUrl).toBe('https://email.eu-west-1.amazonaws.com/v2/email/outbound-emails');
    expect(sesPayload.FromEmailAddress).toBe('login@newleaf.example');
  });
});
