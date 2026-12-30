import { generateUuidV7 } from '@newleaf/shared';
import { eq } from 'drizzle-orm';
import type { AppConfig } from '../config.js';
import type { AppDatabase } from '../db/client.js';
import { moderationBlocklists } from '../db/schema.js';

/**
 * Baseline well-known public disposable email providers (non-confidential),
 * supplemented dynamically at runtime by `DISPOSABLE_EMAIL_DOMAINS` env var
 * AND confidential rows in Postgres `moderation_blocklists` (`kind = 'disposable_domain'`).
 */
const BASELINE_DISPOSABLE_DOMAINS = [
  'mailinator.com',
  'guerrillamail.com',
  '10minutemail.com',
  'tempmail.com',
  'yopmail.com',
  'trashmail.com',
  'sharklasers.com',
  'maildrop.cc',
  'getnada.com',
  'temp-mail.org',
] as const;

const BASELINE_RESERVED_HANDLES = [
  'admin',
  'administrator',
  'mod',
  'moderator',
  'support',
  'security',
  'system',
  'root',
  'api',
  'auth',
  'login',
  'logout',
  'help',
  'official',
  'settings',
  'explore',
  'following',
  'foryou',
] as const;

export interface ActiveModerationRule {
  kind: 'keyword' | 'regex' | 'disposable_domain' | 'reserved_handle';
  pattern: string;
  action: 'block' | 'flag' | 'quarantine';
}

export interface TextModerationEvaluation {
  allowed: boolean;
  moderationState: 'clean' | 'flagged' | 'quarantined';
  matchedPattern?: string;
}

export interface ModerationBlocklistService {
  isDisposableEmail: (email: string) => Promise<boolean>;
  checkHandleAllowed: (handle: string) => Promise<{ allowed: boolean; reason?: string }>;
  evaluateText: (text: string) => Promise<TextModerationEvaluation>;
  upsertRule: (input: {
    kind: ActiveModerationRule['kind'];
    pattern: string;
    action?: ActiveModerationRule['action'];
    notes?: string;
    createdBy?: string;
  }) => Promise<void>;
  invalidateCache: () => void;
}

const extractEmailDomain = (email: string): string | null => {
  const atIndex = email.lastIndexOf('@');
  if (atIndex === -1 || atIndex === email.length - 1) {
    return null;
  }

  const domain = email
    .slice(atIndex + 1)
    .trim()
    .toLowerCase()
    .replace(/\.+$/, '');

  return domain.length > 0 ? domain : null;
};

const isDomainOrSubdomainInSet = (domain: string, blockedDomains: ReadonlySet<string>): boolean => {
  if (blockedDomains.has(domain)) {
    return true;
  }

  for (const blockedDomain of blockedDomains) {
    if (domain.endsWith(`.${blockedDomain}`)) {
      return true;
    }
  }

  return false;
};

const doesRuleMatchText = (
  rule: ActiveModerationRule,
  rawText: string,
  loweredText: string,
): boolean => {
  if (rule.kind === 'keyword') {
    const keyword = rule.pattern.toLowerCase();
    return keyword.length > 0 && loweredText.includes(keyword);
  }

  if (rule.kind === 'regex') {
    try {
      return new RegExp(rule.pattern, 'iu').test(rawText);
    } catch {
      // Ignore malformed admin regex rather than crashing user traffic
      return false;
    }
  }

  return false;
};

export const createModerationBlocklistService = (
  db: AppDatabase,
  config: AppConfig,
  options: { cacheTtlMs?: number } = {},
): ModerationBlocklistService => {
  const cacheTtlMs = options.cacheTtlMs ?? 15_000;

  let cachedDbRules: ActiveModerationRule[] | null = null;
  let cacheExpiresAtMs = 0;

  const invalidateCache = (): void => {
    cachedDbRules = null;
    cacheExpiresAtMs = 0;
  };

  const loadActiveDbRules = async (): Promise<ActiveModerationRule[]> => {
    const nowMs = Date.now();
    if (cachedDbRules && nowMs < cacheExpiresAtMs) {
      return cachedDbRules;
    }

    const rows = await db
      .select({
        kind: moderationBlocklists.kind,
        pattern: moderationBlocklists.pattern,
        action: moderationBlocklists.action,
      })
      .from(moderationBlocklists)
      .where(eq(moderationBlocklists.isActive, true));

    cachedDbRules = rows.map((row) => ({
      kind: row.kind,
      pattern: row.pattern.trim(),
      action: row.action,
    }));
    cacheExpiresAtMs = nowMs + cacheTtlMs;

    return cachedDbRules;
  };

  const isDisposableEmail = async (email: string): Promise<boolean> => {
    const domain = extractEmailDomain(email);
    if (!domain) return true;

    const dbRules = await loadActiveDbRules();
    const dbDisposableDomains = dbRules
      .filter((rule) => rule.kind === 'disposable_domain' && rule.action === 'block')
      .map((rule) => rule.pattern.toLowerCase());

    const blockedDomains = new Set<string>([
      ...BASELINE_DISPOSABLE_DOMAINS,
      ...config.disposableEmailDomains,
      ...dbDisposableDomains,
    ]);

    return isDomainOrSubdomainInSet(domain, blockedDomains);
  };

  const evaluateText = async (text: string): Promise<TextModerationEvaluation> => {
    const loweredText = text.toLowerCase();
    const dbRules = await loadActiveDbRules();

    const envKeywordRules: ActiveModerationRule[] = config.moderationBlocklistTerms.map((term) => ({
      kind: 'keyword',
      pattern: term,
      action: 'block',
    }));

    const textRules = [
      ...envKeywordRules,
      ...dbRules.filter((rule) => rule.kind === 'keyword' || rule.kind === 'regex'),
    ];

    let highestState: 'clean' | 'flagged' | 'quarantined' = 'clean';
    let matchedPattern: string | undefined;

    for (const rule of textRules) {
      if (!doesRuleMatchText(rule, text, loweredText)) {
        continue;
      }

      if (rule.action === 'block') {
        return {
          allowed: false,
          moderationState: 'quarantined',
          matchedPattern: rule.pattern,
        };
      }

      if (rule.action === 'quarantine') {
        highestState = 'quarantined';
        matchedPattern = rule.pattern;
      } else if (rule.action === 'flag' && highestState === 'clean') {
        highestState = 'flagged';
        matchedPattern = rule.pattern;
      }
    }

    if (matchedPattern !== undefined) {
      return { allowed: true, moderationState: highestState, matchedPattern };
    }

    return { allowed: true, moderationState: highestState };
  };

  const checkHandleAllowed = async (
    handle: string,
  ): Promise<{ allowed: boolean; reason?: string }> => {
    const normalizedHandle = handle.trim().toLowerCase();
    const dbRules = await loadActiveDbRules();

    const dbReservedHandles = dbRules
      .filter((rule) => rule.kind === 'reserved_handle')
      .map((rule) => rule.pattern.toLowerCase());

    const reservedHandles = new Set<string>([
      ...BASELINE_RESERVED_HANDLES,
      ...config.moderationReservedHandles,
      ...dbReservedHandles,
    ]);

    if (reservedHandles.has(normalizedHandle)) {
      return { allowed: false, reason: 'This handle is reserved.' };
    }

    const textEvaluation = await evaluateText(normalizedHandle);
    if (!textEvaluation.allowed || textEvaluation.moderationState !== 'clean') {
      return { allowed: false, reason: 'This handle is not permitted.' };
    }

    return { allowed: true };
  };

  const upsertRule = async (input: {
    kind: ActiveModerationRule['kind'];
    pattern: string;
    action?: ActiveModerationRule['action'];
    notes?: string;
    createdBy?: string;
  }): Promise<void> => {
    const now = new Date();
    const action = input.action ?? 'block';
    const notes = input.notes ?? '';

    await db
      .insert(moderationBlocklists)
      .values({
        id: generateUuidV7(),
        kind: input.kind,
        pattern: input.pattern.trim(),
        action,
        isActive: true,
        notes,
        createdBy: input.createdBy ?? null,
        createdAt: now,
        updatedAt: now,
      })
      .onConflictDoUpdate({
        target: [moderationBlocklists.kind, moderationBlocklists.pattern],
        set: {
          action,
          isActive: true,
          notes,
          updatedAt: now,
        },
      });

    invalidateCache();
  };

  return {
    isDisposableEmail,
    checkHandleAllowed,
    evaluateText,
    upsertRule,
    invalidateCache,
  };
};
