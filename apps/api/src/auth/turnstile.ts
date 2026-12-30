export interface TurnstileVerifyInput {
  token: string;
  remoteIp?: string | undefined;
}

export interface TurnstileVerifyResult {
  success: boolean;
  errorCodes: string[];
}

export interface TurnstileVerifier {
  verify: (input: TurnstileVerifyInput) => Promise<TurnstileVerifyResult>;
}

const TURNSTILE_SITEVERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

interface CloudflareSiteverifyJson {
  success?: unknown;
  'error-codes'?: unknown;
}

const buildSiteverifyFormBody = (secretKey: string, input: TurnstileVerifyInput): string => {
  const form = new URLSearchParams();
  form.set('secret', secretKey);
  form.set('response', input.token.trim());
  if (input.remoteIp) {
    form.set('remoteip', input.remoteIp);
  }
  return form.toString();
};

const extractErrorCodes = (rawCodes: unknown): string[] => {
  if (!Array.isArray(rawCodes)) return [];
  return rawCodes.filter((code): code is string => typeof code === 'string');
};

/**
 * Creates a Cloudflare Turnstile verifier that validates bot-challenge tokens against `siteverify`.
 */
export const createCloudflareTurnstileVerifier = (options: {
  secretKey: string;
  fetchImpl?: typeof globalThis.fetch;
  timeoutMs?: number;
}): TurnstileVerifier => {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 5_000;

  const verify = async (input: TurnstileVerifyInput): Promise<TurnstileVerifyResult> => {
    if (!input.token || input.token.trim().length === 0) {
      return { success: false, errorCodes: ['missing-input-response'] };
    }

    try {
      const response = await fetchImpl(TURNSTILE_SITEVERIFY_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: buildSiteverifyFormBody(options.secretKey, input),
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (!response.ok) {
        return { success: false, errorCodes: [`http-${String(response.status)}`] };
      }

      const payload = (await response.json()) as CloudflareSiteverifyJson;
      return {
        success: payload.success === true,
        errorCodes: extractErrorCodes(payload['error-codes']),
      };
    } catch {
      return { success: false, errorCodes: ['turnstile-network-error'] };
    }
  };

  return { verify };
};
