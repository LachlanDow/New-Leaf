import { type SQL, sql } from 'drizzle-orm';
import {
  type AnyPgColumn,
  bigint,
  boolean,
  check,
  customType,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  smallint,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';

/**
 * Custom Postgres `BYTEA` mapping to Node `Buffer` (`Uint8Array` subclass) for
 * AES-256-GCM ciphertexts, HMAC blind indexes, session token hashes, and WebAuthn keys.
 */
export const bytea = customType<{ data: Buffer; driverData: Buffer | Uint8Array | string }>({
  dataType: () => 'bytea',
  toDriver: (value: Buffer): Buffer => (Buffer.isBuffer(value) ? value : Buffer.from(value)),
  fromDriver: (value: Buffer | Uint8Array | string): Buffer => {
    if (Buffer.isBuffer(value)) return value;
    if (value instanceof Uint8Array) return Buffer.from(value);
    if (typeof value === 'string' && value.startsWith('\\x')) {
      return Buffer.from(value.slice(2), 'hex');
    }
    return Buffer.from(value, 'binary');
  },
});

/**
 * Case-insensitive `CITEXT` column type for `@handle` uniqueness and lookups.
 */
export const citext = customType<{ data: string; driverData: string }>({
  dataType: () => 'citext',
});

// ============================================================================
// 4.1 CORE PERSISTENT TABLES (`LOGGED`)
// ============================================================================

/**
 * 1. USERS — Includes zero-cost v2 Private Account seam (`is_private`, locked `FALSE` in v1)
 * and GDPR/COPPA/DSA lifecycle columns.
 */
export const users = pgTable(
  'users',
  {
    id: uuid('id').primaryKey(),
    handle: citext('handle').notNull().unique(),
    displayName: text('display_name').notNull(),
    bio: text('bio').notNull().default(''),
    emailCipher: bytea('email_cipher').notNull(),
    emailHash: bytea('email_hash').notNull().unique(),
    avatarStyle: smallint('avatar_style').notNull().default(0),
    avatarSeed: text('avatar_seed').notNull(),
    /** v2 private-account seam (enforced FALSE in v1 via check/application logic, ready for v2 without table rewrite) */
    isPrivate: boolean('is_private').notNull().default(false),
    role: text('role').$type<'user' | 'moderator' | 'admin'>().notNull().default('user'),
    trustTier: smallint('trust_tier').notNull().default(0),
    followerCount: integer('follower_count').notNull().default(0),
    followingCount: integer('following_count').notNull().default(0),
    ageVerifiedAt: timestamp('age_verified_at', { withTimezone: true }).notNull(),
    jurisdictionTier: text('jurisdiction_tier').$type<'13_plus' | '16_plus'>().notNull(),
    suspendedAt: timestamp('suspended_at', { withTimezone: true }),
    deletedAt: timestamp('deleted_at', { withTimezone: true }),
    purgeAfter: timestamp('purge_after', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    check('users_handle_format_chk', sql`${t.handle} ~ '^[a-zA-Z0-9_]{3,20}$'`),
    check('users_display_name_len_chk', sql`char_length(${t.displayName}) BETWEEN 1 AND 40`),
    check('users_bio_bytes_chk', sql`octet_length(${t.bio}) <= 1024`),
    check('users_role_chk', sql`${t.role} IN ('user', 'moderator', 'admin')`),
    check('users_jurisdiction_tier_chk', sql`${t.jurisdictionTier} IN ('13_plus', '16_plus')`),
    index('idx_users_handle_trgm')
      .using('gin', sql`${t.handle} gin_trgm_ops`)
      .where(sql`${t.deletedAt} IS NULL`),
    index('idx_users_display_trgm')
      .using('gin', sql`${t.displayName} gin_trgm_ops`)
      .where(sql`${t.deletedAt} IS NULL`),
  ],
);

/**
 * 2. PASSKEY CREDENTIALS — WebAuthn public keys & signature counters.
 */
export const passkeyCredentials = pgTable(
  'passkey_credentials',
  {
    credentialId: bytea('credential_id').primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    publicKey: bytea('public_key').notNull(),
    signCount: bigint('sign_count', { mode: 'number' }).notNull().default(0),
    transports: text('transports').array().notNull().default(sql`'{}'::text[]`),
    deviceLabel: text('device_label').notNull().default('Passkey'),
    lastUsedAt: timestamp('last_used_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('idx_passkeys_user').on(t.userId)],
);

/**
 * 3. OPAQUE SESSIONS — Server-side hashed session tokens (`__Host-session`) + per-session CSRF secrets.
 */
export const sessions = pgTable(
  'sessions',
  {
    tokenHash: bytea('token_hash').primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    csrfSecret: bytea('csrf_secret').notNull(),
    userAgentShort: text('user_agent_short'),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    lastActiveAt: timestamp('last_active_at', { withTimezone: true }).notNull().defaultNow(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('idx_sessions_user').on(t.userId), index('idx_sessions_expiry').on(t.expiresAt)],
);

/**
 * 4. POSTS & NESTED REPLIES — Immutable 160-grapheme plain text.
 */
export const posts = pgTable(
  'posts',
  {
    id: uuid('id').primaryKey(),
    authorId: uuid('author_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    parentPostId: uuid('parent_post_id').references((): AnyPgColumn => posts.id, {
      onDelete: 'set null',
    }),
    rootPostId: uuid('root_post_id').references((): AnyPgColumn => posts.id, {
      onDelete: 'set null',
    }),
    replyDepth: smallint('reply_depth').notNull().default(0),
    content: text('content').notNull(),
    graphemeCount: smallint('grapheme_count').notNull(),
    likeCount: integer('like_count').notNull().default(0),
    replyCount: integer('reply_count').notNull().default(0),
    shareCount: integer('share_count').notNull().default(0),
    impressionCount: integer('impression_count').notNull().default(0),
    meaningfulReadCount: integer('meaningful_read_count').notNull().default(0),
    moderationState: text('moderation_state')
      .$type<'clean' | 'flagged' | 'quarantined' | 'removed'>()
      .notNull()
      .default('clean'),
    deletedAt: timestamp('deleted_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    check('posts_reply_depth_chk', sql`${t.replyDepth} >= 0 AND ${t.replyDepth} <= 32`),
    check('posts_content_bytes_chk', sql`octet_length(${t.content}) BETWEEN 1 AND 1024`),
    check('posts_grapheme_count_chk', sql`${t.graphemeCount} BETWEEN 1 AND 160`),
    check(
      'posts_moderation_state_chk',
      sql`${t.moderationState} IN ('clean', 'flagged', 'quarantined', 'removed')`,
    ),
    index('idx_posts_fyp_candidates')
      .on(sql`${t.createdAt} DESC`)
      .where(
        sql`${t.parentPostId} IS NULL AND ${t.deletedAt} IS NULL AND ${t.moderationState} IN ('clean', 'flagged')`,
      ),
    index('idx_posts_author_created')
      .on(t.authorId, sql`${t.id} DESC`)
      .where(sql`${t.parentPostId} IS NULL AND ${t.deletedAt} IS NULL`),
    index('idx_posts_thread_root')
      .on(t.rootPostId, sql`${t.id} ASC`)
      .where(sql`${t.rootPostId} IS NOT NULL`),
  ],
);

/**
 * 5a. FOLLOWS — Includes zero-cost v2 `'pending'` status seam for private follow requests.
 */
export const follows = pgTable(
  'follows',
  {
    followerId: uuid('follower_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    followeeId: uuid('followee_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    /** v2 private-account seam (`'accepted'` in v1; `'pending'` ready for v2 private follow requests) */
    status: text('status').$type<'accepted' | 'pending'>().notNull().default('accepted'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: 'follows_pkey', columns: [t.followerId, t.followeeId] }),
    check('follows_status_chk', sql`${t.status} IN ('accepted', 'pending')`),
    check('follows_no_self_follow_chk', sql`${t.followerId} <> ${t.followeeId}`),
    index('idx_follows_followee').on(t.followeeId, t.status),
  ],
);

/**
 * 5b. USER BLOCKS — Bidirectional visibility & interaction block graph.
 */
export const userBlocks = pgTable(
  'user_blocks',
  {
    blockerId: uuid('blocker_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    blockedId: uuid('blocked_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: 'user_blocks_pkey', columns: [t.blockerId, t.blockedId] }),
    check('user_blocks_no_self_chk', sql`${t.blockerId} <> ${t.blockedId}`),
    index('idx_blocks_reverse').on(t.blockedId, t.blockerId),
  ],
);

/**
 * 5c. USER MUTES — Unidirectional feed suppression graph.
 */
export const userMutes = pgTable(
  'user_mutes',
  {
    muterId: uuid('muter_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    mutedId: uuid('muted_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: 'user_mutes_pkey', columns: [t.muterId, t.mutedId] }),
    check('user_mutes_no_self_chk', sql`${t.muterId} <> ${t.mutedId}`),
  ],
);

/**
 * 5d. LIKES — Per-user post likes.
 */
export const likes = pgTable(
  'likes',
  {
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    postId: uuid('post_id')
      .notNull()
      .references(() => posts.id, { onDelete: 'cascade' }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: 'likes_pkey', columns: [t.userId, t.postId] }),
    index('idx_likes_post').on(t.postId),
  ],
);

/**
 * 6. SEEN POSTS & DWELL TELEMETRY — Feed deduplication & read-dwell scoring signal.
 */
export const seenPosts = pgTable(
  'seen_posts',
  {
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    postId: uuid('post_id').notNull(),
    maxDwellMs: integer('max_dwell_ms').notNull().default(0),
    seenAt: timestamp('seen_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: 'seen_posts_pkey', columns: [t.userId, t.postId] }),
    index('idx_seen_posts_cleanup').on(t.seenAt),
  ],
);

/**
 * 7a. NOTIFICATIONS — Stateless polled activity inbox.
 */
export const notifications = pgTable(
  'notifications',
  {
    id: uuid('id').primaryKey(),
    recipientId: uuid('recipient_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    actorId: uuid('actor_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    kind: text('kind').$type<'like' | 'reply' | 'mention' | 'follow'>().notNull(),
    postId: uuid('post_id').references(() => posts.id, { onDelete: 'cascade' }),
    readAt: timestamp('read_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    check('notifications_kind_chk', sql`${t.kind} IN ('like', 'reply', 'mention', 'follow')`),
    index('idx_notifications_inbox').on(t.recipientId, sql`${t.id} DESC`),
  ],
);

/**
 * 7b. PUSH SUBSCRIPTIONS — Web Push VAPID endpoints.
 */
export const pushSubscriptions = pgTable('push_subscriptions', {
  id: uuid('id').primaryKey(),
  userId: uuid('user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  endpoint: text('endpoint').notNull().unique(),
  p256dhKey: text('p256dh_key').notNull(),
  authKey: text('auth_key').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

/**
 * 7c. REPORTS — User & AI safety reports feeding the moderation queue.
 */
export const reports = pgTable(
  'reports',
  {
    id: uuid('id').primaryKey(),
    reporterId: uuid('reporter_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    targetPostId: uuid('target_post_id').references(() => posts.id, { onDelete: 'set null' }),
    targetUserId: uuid('target_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    reason: text('reason')
      .$type<'spam' | 'harassment' | 'hate' | 'illegal_severe' | 'self_harm' | 'other'>()
      .notNull(),
    aiScoresJson: jsonb('ai_scores_json').$type<Record<string, number> | null>(),
    status: text('status').$type<'open' | 'actioned' | 'dismissed'>().notNull().default('open'),
    resolvedBy: uuid('resolved_by').references(() => users.id, { onDelete: 'set null' }),
    resolvedAt: timestamp('resolved_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    check(
      'reports_reason_chk',
      sql`${t.reason} IN ('spam', 'harassment', 'hate', 'illegal_severe', 'self_harm', 'other')`,
    ),
    check('reports_status_chk', sql`${t.status} IN ('open', 'actioned', 'dismissed')`),
    index('idx_reports_open')
      .on(t.status, sql`${t.createdAt} ASC`)
      .where(sql`${t.status} = 'open'`),
  ],
);

/**
 * 8. MODERATION BLOCKLISTS (`LOGGED`) — Runtime confidential anti-spam, keyword/regex,
 * disposable-email-domain, and reserved-handle rules stored in Postgres (supplemented by env vars)
 * so sensitive anti-abuse filters are never hardcoded in the public Git repository.
 */
export const moderationBlocklists = pgTable(
  'moderation_blocklists',
  {
    id: uuid('id').primaryKey(),
    kind: text('kind')
      .$type<'keyword' | 'regex' | 'disposable_domain' | 'reserved_handle'>()
      .notNull(),
    pattern: citext('pattern').notNull(),
    action: text('action').$type<'block' | 'flag' | 'quarantine'>().notNull().default('block'),
    isActive: boolean('is_active').notNull().default(true),
    notes: text('notes').notNull().default(''),
    createdBy: uuid('created_by').references(() => users.id, { onDelete: 'set null' }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    check(
      'moderation_blocklists_kind_chk',
      sql`${t.kind} IN ('keyword', 'regex', 'disposable_domain', 'reserved_handle')`,
    ),
    check('moderation_blocklists_action_chk', sql`${t.action} IN ('block', 'flag', 'quarantine')`),
    check(
      'moderation_blocklists_pattern_len_chk',
      sql`char_length(${t.pattern}) BETWEEN 1 AND 512`,
    ),
    uniqueIndex('idx_moderation_blocklists_kind_pattern').on(t.kind, t.pattern),
    index('idx_moderation_blocklists_active').on(t.kind).where(sql`${t.isActive} = TRUE`),
  ],
);

// ============================================================================
// 4.2 HIGH-SPEED EPHEMERAL TABLES (`UNLOGGED`)
// Note: Created with `CREATE UNLOGGED TABLE` in SQL migrations (`relpersistence = 'u'`)
// to bypass WAL disk syncs for high-frequency OTPs, WebAuthn challenges, and rate limits.
// ============================================================================

export const UNLOGGED_TABLE_NAMES = [
  'email_otps',
  'webauthn_challenges',
  'rate_limit_counters',
] as const;

/**
 * 9. EMAIL OTPS (`UNLOGGED`) — 6-digit CSPRNG OTP HMAC-SHA256 hashes (10-min TTL, max 5 guesses).
 */
export const emailOtps = pgTable('email_otps', {
  emailHash: bytea('email_hash').primaryKey(),
  codeHash: bytea('code_hash').notNull(),
  attemptCount: smallint('attempt_count').notNull().default(0),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

/**
 * 10. WEBAUTHN CHALLENGES (`UNLOGGED`) — Single-use ceremony challenges for registration & login.
 */
export const webauthnChallenges = pgTable(
  'webauthn_challenges',
  {
    challengeId: uuid('challenge_id').primaryKey(),
    userId: uuid('user_id'),
    challengeBytes: bytea('challenge_bytes').notNull(),
    purpose: text('purpose').$type<'register' | 'authenticate'>().notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  },
  (t) => [
    check('webauthn_challenges_purpose_chk', sql`${t.purpose} IN ('register', 'authenticate')`),
  ],
);

/**
 * 11. RATE LIMIT COUNTERS (`UNLOGGED`) — Sliding-window sub-bucket counters keyed by daily-salted IP/key hashes.
 */
export const rateLimitCounters = pgTable(
  'rate_limit_counters',
  {
    bucketKey: text('bucket_key').notNull(),
    windowStart: timestamp('window_start', { withTimezone: true }).notNull(),
    hitCount: integer('hit_count').notNull().default(1),
  },
  (t) => [primaryKey({ name: 'rate_limit_counters_pkey', columns: [t.bucketKey, t.windowStart] })],
);

// ============================================================================
// V2 PRIVATE-ACCOUNT VISIBILITY SEAM HELPER (`PLAN.md` D-12)
// ============================================================================

/**
 * Centralized SQL visibility predicate seam (PLAN.md D-12).
 * Ensures every feed, profile, and thread query can gate on `users.is_private` + `follows.status = 'accepted'`
 * + active account status + bidirectional blocks without rewriting queries when v2 Private Accounts unlock.
 */
export const buildAccountVisibilitySql = (
  authorIdColumn: AnyPgColumn | SQL,
  viewerUserId: string | null,
): SQL => {
  if (!viewerUserId) {
    return sql`EXISTS (
      SELECT 1 FROM ${users} u_vis
      WHERE u_vis.id = ${authorIdColumn}
        AND u_vis.deleted_at IS NULL
        AND u_vis.suspended_at IS NULL
        AND u_vis.is_private = FALSE
    )`;
  }

  return sql`EXISTS (
    SELECT 1 FROM ${users} u_vis
    WHERE u_vis.id = ${authorIdColumn}
      AND u_vis.deleted_at IS NULL
      AND u_vis.suspended_at IS NULL
      AND (
        u_vis.is_private = FALSE
        OR u_vis.id = ${viewerUserId}::uuid
        OR EXISTS (
          SELECT 1 FROM ${follows} f_vis
          WHERE f_vis.follower_id = ${viewerUserId}::uuid
            AND f_vis.followee_id = u_vis.id
            AND f_vis.status = 'accepted'
        )
      )
      AND NOT EXISTS (
        SELECT 1 FROM ${userBlocks} b_vis
        WHERE (b_vis.blocker_id = ${viewerUserId}::uuid AND b_vis.blocked_id = u_vis.id)
           OR (b_vis.blocker_id = u_vis.id AND b_vis.blocked_id = ${viewerUserId}::uuid)
      )
  )`;
};
