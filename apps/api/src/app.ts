import { zValidator } from '@hono/zod-validator';
import { createPostRequestSchema, sanitizeAndValidatePostText } from '@newleaf/shared';
import { Hono } from 'hono';
import { secureHeaders } from 'hono/secure-headers';
import { type EmailProvider, createEmailProvider } from './auth/email-provider.js';
import { createAuthRoutes } from './auth/routes.js';
import {
  type AuthVariables,
  createOriginGuardMiddleware,
  createSessionMiddleware,
} from './auth/session.js';
import { type TurnstileVerifier, createCloudflareTurnstileVerifier } from './auth/turnstile.js';
import { type AppConfig, loadConfig } from './config.js';
import { type AppDatabase, createDatabase } from './db/client.js';
import {
  type ModerationBlocklistService,
  createModerationBlocklistService,
} from './security/moderation-blocklist.js';

export interface CreateAppOptions {
  db?: AppDatabase;
  config?: AppConfig;
  emailProvider?: EmailProvider;
  turnstileVerifier?: TurnstileVerifier;
  moderationBlocklist?: ModerationBlocklistService;
  clock?: () => Date;
  requireOriginOnAllMutations?: boolean;
}

/**
 * Wraps `AppDatabase` in a lazy initializer so pure stateless tests (`/healthz`, `/api/v1/posts/validate`)
 * never open a Postgres TCP pool unless a database-backed route or session cookie is accessed.
 */
const createLazyDatabaseProxy = (initialDb?: AppDatabase): AppDatabase => {
  let dbInstance: AppDatabase | undefined = initialDb;

  const getOrCreateDb = (): AppDatabase => {
    if (!dbInstance) {
      dbInstance = createDatabase();
    }
    return dbInstance;
  };

  return new Proxy({} as AppDatabase, {
    get: (_target, prop, receiver) => {
      const activeDb = getOrCreateDb();
      const value = Reflect.get(activeDb, prop, receiver);
      return typeof value === 'function' ? value.bind(activeDb) : value;
    },
  });
};

/**
 * Creates the stateless Hono API application with defense-in-depth security headers,
 * `Origin` + `X-CSRF-Token` enforcement, opaque `__Host-session` sessions, Email OTP,
 * WebAuthn Passkeys, and end-to-end typed RPC routes for the React PWA.
 */
export const createApp = (options: CreateAppOptions = {}) => {
  const config = options.config ?? loadConfig();
  const db = createLazyDatabaseProxy(options.db);

  const emailProvider = options.emailProvider ?? createEmailProvider(config);
  const turnstileVerifier =
    options.turnstileVerifier ??
    createCloudflareTurnstileVerifier({ secretKey: config.turnstileSecretKey });
  const moderationBlocklist =
    options.moderationBlocklist ?? createModerationBlocklistService(db, config);

  const app = new Hono<{ Variables: AuthVariables }>();

  // 1. Strict HTTP security headers on every API response
  app.use(
    '*',
    secureHeaders({
      contentSecurityPolicy: {
        defaultSrc: ["'none'"],
        frameAncestors: ["'none'"],
        baseUri: ["'none'"],
      },
      strictTransportSecurity: 'max-age=63072000; includeSubDomains; preload',
      xContentTypeOptions: 'nosniff',
      xFrameOptions: 'DENY',
      referrerPolicy: 'strict-origin-when-cross-origin',
      permissionsPolicy: {
        camera: [],
        microphone: [],
        geolocation: [],
      },
    }),
  );

  // 2. Cross-site `Origin` & `Sec-Fetch-Site` defense on state-changing requests
  app.use(
    '/api/*',
    createOriginGuardMiddleware(config, {
      ...(options.requireOriginOnAllMutations !== undefined
        ? { requireOriginOnAllMutations: options.requireOriginOnAllMutations }
        : {}),
    }),
  );

  // 3. Opaque `__Host-session` loader (queries Postgres only when cookie is present)
  app.use('/api/*', createSessionMiddleware(db, config, options.clock));

  const authRoutes = createAuthRoutes({
    db,
    config,
    emailProvider,
    turnstileVerifier,
    moderationBlocklist,
    clock: options.clock,
  });

  return app
    .get('/healthz', (c) => {
      c.header('Cache-Control', 'no-store');
      return c.json({
        status: 'ok' as const,
        service: 'newleaf-api',
        version: '0.1.0',
      });
    })
    .route('/api/v1/auth', authRoutes)
    .post('/api/v1/posts/validate', zValidator('json', createPostRequestSchema), (c) => {
      const body = c.req.valid('json');
      const result = sanitizeAndValidatePostText(body.content);

      if (!result.ok) {
        return c.json({ ok: false as const, error: result.message, code: result.code }, 400);
      }

      return c.json({
        ok: true as const,
        text: result.text,
        graphemeCount: result.graphemeCount,
        byteLength: result.byteLength,
        mentions: result.mentions,
      });
    });
};

export type AppType = ReturnType<typeof createApp>;
