import { zValidator } from '@hono/zod-validator';
import {
  type PasskeyAuthenticateVerifyRequest,
  type PasskeyRegisterVerifyRequest,
  base64UrlSchema,
  otpRequestSchema,
  otpVerifySchema,
  passkeyAuthenticateOptionsSchema,
  passkeyAuthenticateVerifySchema,
  passkeyRegisterVerifySchema,
} from '@newleaf/shared';
import type {
  AuthenticationExtensionsClientOutputs,
  AuthenticationResponseJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { type Context, Hono } from 'hono';
import { getCookie } from 'hono/cookie';
import { z } from 'zod';
import type { AppConfig } from '../config.js';
import type { AppDatabase } from '../db/client.js';
import type { ModerationBlocklistService } from '../security/moderation-blocklist.js';
import { createRateLimitMiddleware, extractClientIp } from '../security/rate-limiter.js';
import type { EmailProvider } from './email-provider.js';
import { requestEmailOtp, verifyEmailOtp } from './otp-service.js';
import {
  beginPasskeyAuthentication,
  beginPasskeyRegistration,
  deleteUserPasskey,
  finishPasskeyAuthentication,
  finishPasskeyRegistration,
  listUserPasskeys,
} from './passkey-service.js';
import {
  type AuthVariables,
  SESSION_COOKIE_NAME,
  clearOpaqueSessionCookie,
  createRequireAuthMiddleware,
  revokeAllUserSessions,
  revokeOpaqueSessionByCookie,
  setOpaqueSessionCookie,
} from './session.js';
import type { TurnstileVerifier } from './turnstile.js';

export interface AuthRouterDependencies {
  db: AppDatabase;
  config: AppConfig;
  emailProvider: EmailProvider;
  turnstileVerifier: TurnstileVerifier;
  moderationBlocklist: ModerationBlocklistService;
  clock?: (() => Date) | undefined;
}

const credentialIdParamSchema = z.object({
  credentialId: base64UrlSchema,
});

const toRegistrationResponseJson = (
  raw: PasskeyRegisterVerifyRequest['response'],
): RegistrationResponseJSON => ({
  id: raw.id,
  rawId: raw.rawId,
  type: raw.type,
  clientExtensionResults: raw.clientExtensionResults as AuthenticationExtensionsClientOutputs,
  ...(raw.authenticatorAttachment !== undefined
    ? { authenticatorAttachment: raw.authenticatorAttachment }
    : {}),
  response: {
    clientDataJSON: raw.response.clientDataJSON,
    attestationObject: raw.response.attestationObject,
    ...(raw.response.authenticatorData !== undefined
      ? { authenticatorData: raw.response.authenticatorData }
      : {}),
    ...(raw.response.transports !== undefined ? { transports: raw.response.transports } : {}),
    ...(raw.response.publicKeyAlgorithm !== undefined
      ? { publicKeyAlgorithm: raw.response.publicKeyAlgorithm }
      : {}),
    ...(raw.response.publicKey !== undefined ? { publicKey: raw.response.publicKey } : {}),
  },
});

const toAuthenticationResponseJson = (
  raw: PasskeyAuthenticateVerifyRequest['response'],
): AuthenticationResponseJSON => ({
  id: raw.id,
  rawId: raw.rawId,
  type: raw.type,
  clientExtensionResults: raw.clientExtensionResults as AuthenticationExtensionsClientOutputs,
  ...(raw.authenticatorAttachment !== undefined
    ? { authenticatorAttachment: raw.authenticatorAttachment }
    : {}),
  response: {
    clientDataJSON: raw.response.clientDataJSON,
    authenticatorData: raw.response.authenticatorData,
    signature: raw.response.signature,
    ...(raw.response.userHandle !== undefined ? { userHandle: raw.response.userHandle } : {}),
  },
});

/**
 * Revokes any pre-existing `__Host-session` cookie before issuing a newly authenticated session
 * so session-fixation attacks cannot survive login transitions.
 */
const revokeExistingSessionIfPresent = async (
  c: Context,
  db: AppDatabase,
  config: AppConfig,
): Promise<void> => {
  const existingCookie = getCookie(c, SESSION_COOKIE_NAME);
  if (existingCookie) {
    await revokeOpaqueSessionByCookie(db, config, existingCookie);
  }
};

export const createAuthRoutes = (deps: AuthRouterDependencies) => {
  const getNow = deps.clock ?? (() => new Date());
  const requireAuth = createRequireAuthMiddleware();
  const clockOption = deps.clock ? { clock: deps.clock } : {};

  const otpRequestIpLimiter = createRateLimitMiddleware(deps.db, deps.config, {
    namespace: 'auth:otp:req',
    limit: 5,
    windowMs: 10 * 60 * 1000,
    ...clockOption,
  });

  const otpVerifyIpLimiter = createRateLimitMiddleware(deps.db, deps.config, {
    namespace: 'auth:otp:verify',
    limit: 12,
    windowMs: 10 * 60 * 1000,
    ...clockOption,
  });

  const passkeyAuthIpLimiter = createRateLimitMiddleware(deps.db, deps.config, {
    namespace: 'auth:passkey:login',
    limit: 20,
    windowMs: 5 * 60 * 1000,
    ...clockOption,
  });

  const passkeyRegIpLimiter = createRateLimitMiddleware(deps.db, deps.config, {
    namespace: 'auth:passkey:reg',
    limit: 10,
    windowMs: 10 * 60 * 1000,
    ...clockOption,
  });

  return new Hono<{ Variables: AuthVariables }>()
    .use('*', async (c, next) => {
      c.header('Cache-Control', 'no-store');
      await next();
    })
    .get('/session', (c) => {
      const auth = c.get('auth');
      if (!auth) {
        return c.json({ ok: true as const, authenticated: false as const });
      }

      return c.json({
        ok: true as const,
        authenticated: true as const,
        user: auth.user,
        csrfToken: auth.csrfToken,
        expiresAt: auth.expiresAt.toISOString(),
      });
    })
    .post('/otp/request', otpRequestIpLimiter, zValidator('json', otpRequestSchema), async (c) => {
      const payload = c.req.valid('json');
      const outcome = await requestEmailOtp(
        {
          db: deps.db,
          config: deps.config,
          turnstileVerifier: deps.turnstileVerifier,
          emailProvider: deps.emailProvider,
          moderationBlocklist: deps.moderationBlocklist,
        },
        {
          payload,
          remoteIp: extractClientIp(c),
          countryCode: c.req.header('cf-ipcountry'),
          now: getNow(),
        },
      );

      if (!outcome.ok) {
        return c.json(
          { ok: false as const, code: outcome.code, error: outcome.error },
          outcome.status,
        );
      }

      return c.json({ ok: true as const, expiresInSeconds: outcome.expiresInSeconds });
    })
    .post('/otp/verify', otpVerifyIpLimiter, zValidator('json', otpVerifySchema), async (c) => {
      const payload = c.req.valid('json');
      await revokeExistingSessionIfPresent(c, deps.db, deps.config);

      const outcome = await verifyEmailOtp(
        {
          db: deps.db,
          config: deps.config,
          moderationBlocklist: deps.moderationBlocklist,
        },
        {
          payload,
          countryCode: c.req.header('cf-ipcountry'),
          userAgent: c.req.header('user-agent'),
          now: getNow(),
        },
      );

      if (!outcome.ok) {
        return c.json(
          {
            ok: false as const,
            code: outcome.code,
            error: outcome.error,
            ...(outcome.minimumAge !== undefined ? { minimumAge: outcome.minimumAge } : {}),
            ...(outcome.jurisdictionTier !== undefined
              ? { jurisdictionTier: outcome.jurisdictionTier }
              : {}),
          },
          outcome.status,
        );
      }

      setOpaqueSessionCookie(c, outcome.session.rawSessionToken);
      return c.json({
        ok: true as const,
        isNewUser: outcome.isNewUser,
        user: outcome.user,
        csrfToken: outcome.session.csrfToken,
        expiresAt: outcome.session.expiresAt.toISOString(),
      });
    })
    .post('/logout', requireAuth, async (c) => {
      const rawCookie = getCookie(c, SESSION_COOKIE_NAME);
      await revokeOpaqueSessionByCookie(deps.db, deps.config, rawCookie);
      clearOpaqueSessionCookie(c);
      return c.json({ ok: true as const });
    })
    .post('/logout-all', requireAuth, async (c) => {
      const auth = c.get('auth');
      const revokedCount = await revokeAllUserSessions(deps.db, auth.user.id);
      clearOpaqueSessionCookie(c);
      return c.json({ ok: true as const, revokedCount });
    })
    .get('/passkeys', requireAuth, async (c) => {
      const auth = c.get('auth');
      const passkeys = await listUserPasskeys(deps.db, auth.user.id);
      return c.json({ ok: true as const, passkeys });
    })
    .delete(
      '/passkeys/:credentialId',
      requireAuth,
      zValidator('param', credentialIdParamSchema),
      async (c) => {
        const auth = c.get('auth');
        const { credentialId } = c.req.valid('param');
        const wasDeleted = await deleteUserPasskey(deps.db, auth.user.id, credentialId);

        if (!wasDeleted) {
          return c.json(
            { ok: false as const, code: 'PASSKEY_NOT_FOUND' as const, error: 'Passkey not found.' },
            404,
          );
        }

        return c.json({ ok: true as const });
      },
    )
    .post('/passkey/register/options', passkeyRegIpLimiter, requireAuth, async (c) => {
      const auth = c.get('auth');
      const result = await beginPasskeyRegistration(deps.db, deps.config, {
        user: auth.user,
        now: getNow(),
      });

      return c.json({
        ok: true as const,
        challengeId: result.challengeId,
        options: result.options,
      });
    })
    .post(
      '/passkey/register/verify',
      passkeyRegIpLimiter,
      requireAuth,
      zValidator('json', passkeyRegisterVerifySchema),
      async (c) => {
        const auth = c.get('auth');
        const body = c.req.valid('json');
        const outcome = await finishPasskeyRegistration(deps.db, deps.config, {
          user: auth.user,
          challengeId: body.challengeId,
          response: toRegistrationResponseJson(body.response),
          deviceLabel: body.deviceLabel,
          now: getNow(),
        });

        if (!outcome.ok) {
          return c.json(
            { ok: false as const, code: outcome.code, error: outcome.error },
            outcome.status,
          );
        }

        return c.json({ ok: true as const, passkey: outcome.passkey });
      },
    )
    .post(
      '/passkey/authenticate/options',
      passkeyAuthIpLimiter,
      zValidator('json', passkeyAuthenticateOptionsSchema),
      async (c) => {
        const body = c.req.valid('json');
        const result = await beginPasskeyAuthentication(deps.db, deps.config, {
          handle: body.handle,
          now: getNow(),
        });

        return c.json({
          ok: true as const,
          challengeId: result.challengeId,
          options: result.options,
        });
      },
    )
    .post(
      '/passkey/authenticate/verify',
      passkeyAuthIpLimiter,
      zValidator('json', passkeyAuthenticateVerifySchema),
      async (c) => {
        const body = c.req.valid('json');
        await revokeExistingSessionIfPresent(c, deps.db, deps.config);

        const outcome = await finishPasskeyAuthentication(deps.db, deps.config, {
          challengeId: body.challengeId,
          response: toAuthenticationResponseJson(body.response),
          userAgent: c.req.header('user-agent'),
          now: getNow(),
        });

        if (!outcome.ok) {
          return c.json(
            { ok: false as const, code: outcome.code, error: outcome.error },
            outcome.status,
          );
        }

        setOpaqueSessionCookie(c, outcome.session.rawSessionToken);
        return c.json({
          ok: true as const,
          user: outcome.user,
          csrfToken: outcome.session.csrfToken,
          expiresAt: outcome.session.expiresAt.toISOString(),
        });
      },
    );
};
