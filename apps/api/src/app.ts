import { createPostRequestSchema, sanitizeAndValidatePostText } from '@chirp160/shared';
import { zValidator } from '@hono/zod-validator';
import { Hono } from 'hono';
import { secureHeaders } from 'hono/secure-headers';

/**
 * Creates the stateless Hono API application with defense-in-depth security headers
 * and end-to-end typed RPC routes for the React PWA.
 */
export function createApp() {
  const app = new Hono();

  // Defense-in-depth HTTP security headers on all API responses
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

  const routes = app
    .get('/healthz', (c) => {
      c.header('Cache-Control', 'no-store');
      return c.json({
        status: 'ok' as const,
        service: 'chirp160-api',
        version: '0.1.0',
      });
    })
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

  return routes;
}

export type AppType = ReturnType<typeof createApp>;
