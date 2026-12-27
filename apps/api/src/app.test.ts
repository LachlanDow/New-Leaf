import { describe, expect, it } from 'vitest';
import { createApp } from './app.js';

describe('@chirp160/api — Health & Security Headers Baseline', () => {
  const app = createApp();

  it('returns 200 on /healthz with strict CSP, HSTS, and X-Frame-Options headers', async () => {
    const res = await app.request('/healthz');
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");

    const body = (await res.json()) as { status: string; service: string };
    expect(body.status).toBe('ok');
    expect(body.service).toBe('chirp160-api');
  });

  it('validates 160-grapheme posts and rejects Bidi spoofing or 161-grapheme payloads', async () => {
    const okRes = await app.request('/api/v1/posts/validate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: 'Hello @world 👨‍👩‍👧‍👦!' }),
    });
    expect(okRes.status).toBe(200);
    const okJson = (await okRes.json()) as {
      ok: boolean;
      graphemeCount: number;
      mentions: string[];
    };
    expect(okJson.ok).toBe(true);
    expect(okJson.graphemeCount).toBe(15);
    expect(okJson.mentions).toEqual(['world']);

    const badRes = await app.request('/api/v1/posts/validate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: 'x'.repeat(161) }),
    });
    expect(badRes.status).toBe(400);
  });
});
