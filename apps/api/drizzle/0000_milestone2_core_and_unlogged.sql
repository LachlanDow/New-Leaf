CREATE EXTENSION IF NOT EXISTS "pg_trgm";
--> statement-breakpoint
CREATE EXTENSION IF NOT EXISTS "citext";
--> statement-breakpoint
CREATE UNLOGGED TABLE "email_otps" (
	"email_hash" "bytea" PRIMARY KEY NOT NULL,
	"code_hash" "bytea" NOT NULL,
	"attempt_count" smallint DEFAULT 0 NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "follows" (
	"follower_id" uuid NOT NULL,
	"followee_id" uuid NOT NULL,
	"status" text DEFAULT 'accepted' NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "follows_pkey" PRIMARY KEY("follower_id","followee_id"),
	CONSTRAINT "follows_status_chk" CHECK ("follows"."status" IN ('accepted', 'pending')),
	CONSTRAINT "follows_no_self_follow_chk" CHECK ("follows"."follower_id" <> "follows"."followee_id")
);
--> statement-breakpoint
CREATE TABLE "likes" (
	"user_id" uuid NOT NULL,
	"post_id" uuid NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "likes_pkey" PRIMARY KEY("user_id","post_id")
);
--> statement-breakpoint
CREATE TABLE "moderation_blocklists" (
	"id" uuid PRIMARY KEY NOT NULL,
	"kind" text NOT NULL,
	"pattern" "citext" NOT NULL,
	"action" text DEFAULT 'block' NOT NULL,
	"is_active" boolean DEFAULT true NOT NULL,
	"notes" text DEFAULT '' NOT NULL,
	"created_by" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "moderation_blocklists_kind_chk" CHECK ("moderation_blocklists"."kind" IN ('keyword', 'regex', 'disposable_domain', 'reserved_handle')),
	CONSTRAINT "moderation_blocklists_action_chk" CHECK ("moderation_blocklists"."action" IN ('block', 'flag', 'quarantine')),
	CONSTRAINT "moderation_blocklists_pattern_len_chk" CHECK (char_length("moderation_blocklists"."pattern") BETWEEN 1 AND 512)
);
--> statement-breakpoint
CREATE TABLE "notifications" (
	"id" uuid PRIMARY KEY NOT NULL,
	"recipient_id" uuid NOT NULL,
	"actor_id" uuid NOT NULL,
	"kind" text NOT NULL,
	"post_id" uuid,
	"read_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "notifications_kind_chk" CHECK ("notifications"."kind" IN ('like', 'reply', 'mention', 'follow'))
);
--> statement-breakpoint
CREATE TABLE "passkey_credentials" (
	"credential_id" "bytea" PRIMARY KEY NOT NULL,
	"user_id" uuid NOT NULL,
	"public_key" "bytea" NOT NULL,
	"sign_count" bigint DEFAULT 0 NOT NULL,
	"transports" text[] DEFAULT '{}'::text[] NOT NULL,
	"device_label" text DEFAULT 'Passkey' NOT NULL,
	"last_used_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "posts" (
	"id" uuid PRIMARY KEY NOT NULL,
	"author_id" uuid NOT NULL,
	"parent_post_id" uuid,
	"root_post_id" uuid,
	"reply_depth" smallint DEFAULT 0 NOT NULL,
	"content" text NOT NULL,
	"grapheme_count" smallint NOT NULL,
	"like_count" integer DEFAULT 0 NOT NULL,
	"reply_count" integer DEFAULT 0 NOT NULL,
	"share_count" integer DEFAULT 0 NOT NULL,
	"impression_count" integer DEFAULT 0 NOT NULL,
	"meaningful_read_count" integer DEFAULT 0 NOT NULL,
	"moderation_state" text DEFAULT 'clean' NOT NULL,
	"deleted_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "posts_reply_depth_chk" CHECK ("posts"."reply_depth" >= 0 AND "posts"."reply_depth" <= 32),
	CONSTRAINT "posts_content_bytes_chk" CHECK (octet_length("posts"."content") BETWEEN 1 AND 1024),
	CONSTRAINT "posts_grapheme_count_chk" CHECK ("posts"."grapheme_count" BETWEEN 1 AND 160),
	CONSTRAINT "posts_moderation_state_chk" CHECK ("posts"."moderation_state" IN ('clean', 'flagged', 'quarantined', 'removed'))
);
--> statement-breakpoint
CREATE TABLE "push_subscriptions" (
	"id" uuid PRIMARY KEY NOT NULL,
	"user_id" uuid NOT NULL,
	"endpoint" text NOT NULL,
	"p256dh_key" text NOT NULL,
	"auth_key" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "push_subscriptions_endpoint_unique" UNIQUE("endpoint")
);
--> statement-breakpoint
CREATE UNLOGGED TABLE "rate_limit_counters" (
	"bucket_key" text NOT NULL,
	"window_start" timestamp with time zone NOT NULL,
	"hit_count" integer DEFAULT 1 NOT NULL,
	CONSTRAINT "rate_limit_counters_pkey" PRIMARY KEY("bucket_key","window_start")
);
--> statement-breakpoint
CREATE TABLE "reports" (
	"id" uuid PRIMARY KEY NOT NULL,
	"reporter_id" uuid NOT NULL,
	"target_post_id" uuid,
	"target_user_id" uuid NOT NULL,
	"reason" text NOT NULL,
	"ai_scores_json" jsonb,
	"status" text DEFAULT 'open' NOT NULL,
	"resolved_by" uuid,
	"resolved_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "reports_reason_chk" CHECK ("reports"."reason" IN ('spam', 'harassment', 'hate', 'illegal_severe', 'self_harm', 'other')),
	CONSTRAINT "reports_status_chk" CHECK ("reports"."status" IN ('open', 'actioned', 'dismissed'))
);
--> statement-breakpoint
CREATE TABLE "seen_posts" (
	"user_id" uuid NOT NULL,
	"post_id" uuid NOT NULL,
	"max_dwell_ms" integer DEFAULT 0 NOT NULL,
	"seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "seen_posts_pkey" PRIMARY KEY("user_id","post_id")
);
--> statement-breakpoint
CREATE TABLE "sessions" (
	"token_hash" "bytea" PRIMARY KEY NOT NULL,
	"user_id" uuid NOT NULL,
	"csrf_secret" "bytea" NOT NULL,
	"user_agent_short" text,
	"expires_at" timestamp with time zone NOT NULL,
	"last_active_at" timestamp with time zone DEFAULT now() NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "user_blocks" (
	"blocker_id" uuid NOT NULL,
	"blocked_id" uuid NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "user_blocks_pkey" PRIMARY KEY("blocker_id","blocked_id"),
	CONSTRAINT "user_blocks_no_self_chk" CHECK ("user_blocks"."blocker_id" <> "user_blocks"."blocked_id")
);
--> statement-breakpoint
CREATE TABLE "user_mutes" (
	"muter_id" uuid NOT NULL,
	"muted_id" uuid NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "user_mutes_pkey" PRIMARY KEY("muter_id","muted_id"),
	CONSTRAINT "user_mutes_no_self_chk" CHECK ("user_mutes"."muter_id" <> "user_mutes"."muted_id")
);
--> statement-breakpoint
CREATE TABLE "users" (
	"id" uuid PRIMARY KEY NOT NULL,
	"handle" "citext" NOT NULL,
	"display_name" text NOT NULL,
	"bio" text DEFAULT '' NOT NULL,
	"email_cipher" "bytea" NOT NULL,
	"email_hash" "bytea" NOT NULL,
	"avatar_style" smallint DEFAULT 0 NOT NULL,
	"avatar_seed" text NOT NULL,
	"is_private" boolean DEFAULT false NOT NULL,
	"role" text DEFAULT 'user' NOT NULL,
	"trust_tier" smallint DEFAULT 0 NOT NULL,
	"follower_count" integer DEFAULT 0 NOT NULL,
	"following_count" integer DEFAULT 0 NOT NULL,
	"age_verified_at" timestamp with time zone NOT NULL,
	"jurisdiction_tier" text NOT NULL,
	"suspended_at" timestamp with time zone,
	"deleted_at" timestamp with time zone,
	"purge_after" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "users_handle_unique" UNIQUE("handle"),
	CONSTRAINT "users_email_hash_unique" UNIQUE("email_hash"),
	CONSTRAINT "users_handle_format_chk" CHECK ("users"."handle" ~ '^[a-zA-Z0-9_]{3,20}$'),
	CONSTRAINT "users_display_name_len_chk" CHECK (char_length("users"."display_name") BETWEEN 1 AND 40),
	CONSTRAINT "users_bio_bytes_chk" CHECK (octet_length("users"."bio") <= 1024),
	CONSTRAINT "users_role_chk" CHECK ("users"."role" IN ('user', 'moderator', 'admin')),
	CONSTRAINT "users_jurisdiction_tier_chk" CHECK ("users"."jurisdiction_tier" IN ('13_plus', '16_plus'))
);
--> statement-breakpoint
CREATE UNLOGGED TABLE "webauthn_challenges" (
	"challenge_id" uuid PRIMARY KEY NOT NULL,
	"user_id" uuid,
	"challenge_bytes" "bytea" NOT NULL,
	"purpose" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	CONSTRAINT "webauthn_challenges_purpose_chk" CHECK ("webauthn_challenges"."purpose" IN ('register', 'authenticate'))
);
--> statement-breakpoint
ALTER TABLE "follows" ADD CONSTRAINT "follows_follower_id_users_id_fk" FOREIGN KEY ("follower_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "follows" ADD CONSTRAINT "follows_followee_id_users_id_fk" FOREIGN KEY ("followee_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "likes" ADD CONSTRAINT "likes_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "likes" ADD CONSTRAINT "likes_post_id_posts_id_fk" FOREIGN KEY ("post_id") REFERENCES "public"."posts"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "moderation_blocklists" ADD CONSTRAINT "moderation_blocklists_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "notifications" ADD CONSTRAINT "notifications_recipient_id_users_id_fk" FOREIGN KEY ("recipient_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "notifications" ADD CONSTRAINT "notifications_actor_id_users_id_fk" FOREIGN KEY ("actor_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "notifications" ADD CONSTRAINT "notifications_post_id_posts_id_fk" FOREIGN KEY ("post_id") REFERENCES "public"."posts"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "passkey_credentials" ADD CONSTRAINT "passkey_credentials_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "posts" ADD CONSTRAINT "posts_author_id_users_id_fk" FOREIGN KEY ("author_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "posts" ADD CONSTRAINT "posts_parent_post_id_posts_id_fk" FOREIGN KEY ("parent_post_id") REFERENCES "public"."posts"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "posts" ADD CONSTRAINT "posts_root_post_id_posts_id_fk" FOREIGN KEY ("root_post_id") REFERENCES "public"."posts"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "push_subscriptions" ADD CONSTRAINT "push_subscriptions_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "reports" ADD CONSTRAINT "reports_reporter_id_users_id_fk" FOREIGN KEY ("reporter_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "reports" ADD CONSTRAINT "reports_target_post_id_posts_id_fk" FOREIGN KEY ("target_post_id") REFERENCES "public"."posts"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "reports" ADD CONSTRAINT "reports_target_user_id_users_id_fk" FOREIGN KEY ("target_user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "reports" ADD CONSTRAINT "reports_resolved_by_users_id_fk" FOREIGN KEY ("resolved_by") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "seen_posts" ADD CONSTRAINT "seen_posts_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "sessions" ADD CONSTRAINT "sessions_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "user_blocks" ADD CONSTRAINT "user_blocks_blocker_id_users_id_fk" FOREIGN KEY ("blocker_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "user_blocks" ADD CONSTRAINT "user_blocks_blocked_id_users_id_fk" FOREIGN KEY ("blocked_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "user_mutes" ADD CONSTRAINT "user_mutes_muter_id_users_id_fk" FOREIGN KEY ("muter_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "user_mutes" ADD CONSTRAINT "user_mutes_muted_id_users_id_fk" FOREIGN KEY ("muted_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_follows_followee" ON "follows" USING btree ("followee_id","status");--> statement-breakpoint
CREATE INDEX "idx_likes_post" ON "likes" USING btree ("post_id");--> statement-breakpoint
CREATE UNIQUE INDEX "idx_moderation_blocklists_kind_pattern" ON "moderation_blocklists" USING btree ("kind","pattern");--> statement-breakpoint
CREATE INDEX "idx_moderation_blocklists_active" ON "moderation_blocklists" USING btree ("kind") WHERE "moderation_blocklists"."is_active" = TRUE;--> statement-breakpoint
CREATE INDEX "idx_notifications_inbox" ON "notifications" USING btree ("recipient_id","id" DESC);--> statement-breakpoint
CREATE INDEX "idx_passkeys_user" ON "passkey_credentials" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "idx_posts_fyp_candidates" ON "posts" USING btree ("created_at" DESC) WHERE "posts"."parent_post_id" IS NULL AND "posts"."deleted_at" IS NULL AND "posts"."moderation_state" IN ('clean', 'flagged');--> statement-breakpoint
CREATE INDEX "idx_posts_author_created" ON "posts" USING btree ("author_id","id" DESC) WHERE "posts"."parent_post_id" IS NULL AND "posts"."deleted_at" IS NULL;--> statement-breakpoint
CREATE INDEX "idx_posts_thread_root" ON "posts" USING btree ("root_post_id","id" ASC) WHERE "posts"."root_post_id" IS NOT NULL;--> statement-breakpoint
CREATE INDEX "idx_reports_open" ON "reports" USING btree ("status","created_at" ASC) WHERE "reports"."status" = 'open';--> statement-breakpoint
CREATE INDEX "idx_seen_posts_cleanup" ON "seen_posts" USING btree ("seen_at");--> statement-breakpoint
CREATE INDEX "idx_sessions_user" ON "sessions" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "idx_sessions_expiry" ON "sessions" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "idx_blocks_reverse" ON "user_blocks" USING btree ("blocked_id","blocker_id");--> statement-breakpoint
CREATE INDEX "idx_users_handle_trgm" ON "users" USING gin ("handle" gin_trgm_ops) WHERE "users"."deleted_at" IS NULL;--> statement-breakpoint
CREATE INDEX "idx_users_display_trgm" ON "users" USING gin ("display_name" gin_trgm_ops) WHERE "users"."deleted_at" IS NULL;