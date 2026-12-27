# Master Research & Production Architecture Plan: 160-Character Social PWA

> **Core Engineering Mandate:** Build a globally shippable, production-hardened, TikTok-style swipeable 160-character text microblogging application prioritizing **radical simplicity**, **defense-in-depth security**, and **near-zero idle cost (~$5/month at launch)** with clean architectural seams to scale past 100,000+ MAU.

---

## 1. Executive Summary

This plan specifies the end-to-end product, security, database, ranking, compliance, and deployment architecture for a pure-text social platform combining **early Twitter's 160-character constraint** with **TikTok's full-screen vertical swipe UX and engagement-velocity discovery engine**.

By enforcing **100% zero binary file uploads** (even for avatars), **immutable posts**, **no clickable external URLs**, **passwordless 6-digit Email OTP + WebAuthn Passkeys**, and a **single-datastore Postgres architecture** behind **Cloudflare's global edge**, we eliminate ~80% of the attack surface, legal liability, and infrastructure cost of traditional social networks while delivering a fast, tactile user experience worldwide.

---

## 2. Complete Decision Register (What Was Decided & Why)

Every architectural and product decision below was established during our structured design-tree review.

### 2.1 Product Surface & UX

| ID | Decision Area | Chosen Approach | Alternatives Rejected | Why This Wins |
| :--- | :--- | :--- | :--- | :--- |
| **D-01** | **Client Platform** | **Responsive Web App + Installable PWA** | Native iOS/Android first; Multi-codebase Web + Native | Single TypeScript codebase, instant global over-the-air updates, zero App Store review delays or 30% platform fees, native-feeling touch swipe & Web Push support on modern iOS/Android. |
| **D-02** | **FYP Feed UX** | **TikTok-Style Full-Screen Vertical Swipe Cards** with right-hand thumb action rail (`Author/+Follow`, `Like`, `Reply Drawer`, `Share`) | Classic Twitter dense timeline; Toggleable list/card FYP | Matches modern mobile muscle memory; focuses attention on one crisp 160-character thought at a time; enables clean per-card dwell/read-time measurement for the FYP ranking engine. |
| **D-03** | **Core Interactions** | **160-char text posts + Likes + Nested Multi-Level Replies + Following + Native Share** | Standalone posts only; Flat 1-level replies; Reposts/Quotes | Gives users real conversation depth (nested threads inside a slide-up reply drawer, like TikTok comments) without cluttering the primary card feed with quote-tweet chains. |
| **D-04** | **Post Mutability** | **Strictly Immutable once published (Delete-Only)** | 60-second edit window; Anytime editing with version history | Prevents viral "bait-and-switch" abuse (changing a popular innocent post into hate speech or scams after accumulating likes/shares) and eliminates edit-audit schema complexity. |
| **D-05** | **Media & Avatars** | **100% Zero Binary Uploads Anywhere** (customizable color/initials or deterministic geometric SVG avatars from seed) | Custom profile image uploads; Image/video attachments in posts | Eliminates S3/object storage bandwidth bills, image-parser RCE/EXIF exploits, and massive global CSAM image-scanning legal/operational liability. |
| **D-06** | **Links & Entities** | **Auto-link `@mentions` only; NO clickable external URLs** inside post text | Clickable external URLs; `#hashtags` | Kills ~90% of financial incentive for phishing bots, malware distributors, and affiliate spammers overnight. External sharing happens *inbound* via our native Share button. |
| **D-07** | **Search Surface** | **Lightweight `@handle` & Display Name Search only** (`pg_trgm`) | Full-text post search + `#hashtags`; Zero search | Lets users find friends and autocomplete `@mentions` quickly while keeping content discovery 100% anchored in the FYP swipe experience. |
| **D-08** | **Notifications** | **Stateless In-App Activity Inbox (polled) + Optional PWA Web Push (VAPID)** for Replies, `@mentions`, and Follows | Persistent WebSockets/SSE; Email notification digests | Re-engages users on mobile home screens via OS push notifications while keeping API containers 100% stateless (zero WebSocket connection pools to scale or drain battery). |

### 2.2 Content Rules, Internationalization & Feed Ranking

| ID | Decision Area | Chosen Approach | Alternatives Rejected | Why This Wins |
| :--- | :--- | :--- | :--- | :--- |
| **D-09** | **160-Char Counting & i18n** | **160 Unicode Extended Grapheme Clusters (`Intl.Segmenter`) + 1,024-byte UTF-8 ceiling + Zalgo combining-mark strip + `dir="auto"`** | Raw JS `.length` (UTF-16 units); 160 raw UTF-8 bytes | Ensures 1 family emoji (`👨‍👩‍👧‍👦`) or CJK/Arabic character counts as `1` human character globally, `dir="auto"` renders RTL (Arabic/Hebrew) and LTR naturally, and the byte/combining cap blocks renderer-crashing Zalgo payloads. |
| **D-10** | **FYP Ranking Engine** | **"TikTok-Lite" SQL Engine** (`Following` \| `For You` top toggle, 0-follower cold-start test pool, weighted dwell + likes + replies + shares per impression with time decay, strict `seen_posts` deduplication) | Pure chronological feed; Simple like-count gravity without dwell/impressions; Heavy `pgvector` ML embeddings | Gives brand-new 0-follower users fair viral distribution and rewards engaging writing (read dwell + conversation) using fast indexed Postgres queries—zero ML GPU infrastructure required. |
| **D-11** | **Mobile Network Smoothness** | **Smart Batching PWA** (prefetch 15–20 FYP cards ahead; batch-flush `seen_posts` + `dwell_ms` every 5 swipes or via `sendBeacon`; Service Worker app-shell cache) | 1-by-1 fetch on swipe; Full offline write-sync IndexedDB | Makes every vertical swipe instantaneous (`0ms` from local memory) even on high-latency international mobile connections, while slashing API request volume by ~80%. |

### 2.3 Privacy, Security, Moderation & Global Legal Compliance

| ID | Decision Area | Chosen Approach | Alternatives Rejected | Why This Wins |
| :--- | :--- | :--- | :--- | :--- |
| **D-12** | **Account Privacy & Future Seams** | **Public-Only Accounts in v1 + 3 Zero-Cost v2 Privacy Seams** (`users.is_private`, `follows.status`, centralized visibility SQL predicate + thread tombstones) | Full Private/Protected accounts in v1; Hardcoded public queries without seams | Keeps v1 caching, viral sharing, and onboarding simple while ensuring Private Accounts can be added in v2 without locking table migrations or rewriting feed/thread queries. |
| **D-13** | **Logged-Out Access** | **Shared Post URLs (`/p/:id`) + OpenGraph Previews + ~5 Teaser FYP Swipes work logged-out**; login required to continue or interact | 100% strict login wall; Unlimited anonymous browsing | Preserves the viral loop of the TikTok-style **Share** button (friends tapping an iMessage/WhatsApp link immediately read the card and preview card metadata) while preventing anonymous bulk scraping. |
| **D-14** | **Auth & Session Model** | **6-Digit Email OTP -> Immediate Passkey (WebAuthn) Enrollment -> Opaque DB Sessions in `HttpOnly; Secure; SameSite=Lax` Cookies + CSRF Token** | Password + 2FA; Email Magic Links; localStorage JWTs; SMS OTP | Magic links break out of installed iOS standalone PWAs into Safari; 6-digit OTP stays inside the PWA. Passkeys give phishing-proof 1-tap biometric re-login (and save OTP email quota!). Server-side opaque sessions allow instant revocation and block XSS token theft. |
| **D-15** | **Anti-Bot & Moderation** | **Cloudflare Turnstile + Disposable-Email Blocklist + Sliding Rate Limits + User Block/Mute/Report + Sync Keyword Gate + Async Free OpenAI `omni-moderation-latest` Queue + Minimal Admin UI** | Unmoderated community-only; Synchronous LLM gate on every post | Stops automated bot signups at the edge, keeps post publishing sub-50ms, and asynchronously screens every post for severe legal/safety violations (self-harm, CSAM solicitation, terror, violence) at $0 API cost. |
| **D-16** | **Global Compliance** | **GDPR / EU DSA / UK OSA / COPPA Baseline**: Jurisdiction-aware 13+ (16+ EEA/UK) DOB age gate, self-serve JSON data export, self-serve account deletion (immediate hide + 14-day hard purge), minimal IP retention | 18+ adults-only gate; Manual email-based GDPR deletion requests | Meets statutory privacy and youth-consent requirements across US, EU, UK, and APAC automatically without manual support tickets. |

### 2.4 Tech Stack, Hosting & Cost-Conscious Operations

| ID | Decision Area | Chosen Approach | Alternatives Rejected | Why This Wins |
| :--- | :--- | :--- | :--- | :--- |
| **D-17** | **Application Stack** | **Full-Stack TypeScript Monorepo**: Node.js (`Hono` + `@hono/node-server`) API + `React` (`Vite` PWA) + `Drizzle ORM` + Shared `Zod` schemas | Fastify; Go + React; Rust + React; Next.js SSR monolith | End-to-end `hono/client` RPC type safety, tiny Web-Standard Fetch dependency tree, shared 160-grapheme validation across client & server, first-class `@simplewebauthn` support. |
| **D-18** | **Datastore Footprint** | **Postgres-Only on Day 1** (Standard ACID tables + `UNLOGGED` tables for rate-limits/OTPs + `pg-boss` for background jobs) | Postgres + Managed Redis + external message broker | One database to secure, monitor, back up, and pay for. Postgres `UNLOGGED` tables bypass WAL disk syncs for ultra-fast ephemeral counters, easily handling <500 req/s (`10k–100k` MAU) before Redis is ever needed. |
| **D-19** | **Scale Target** | **Lean Global Launch (`10k–100k` MAU, `<500 req/s` peak)** with documented horizontal scale triggers | Premature sharding / microservices / active-active multi-master DB | Avoids distributed-systems complexity while keeping stateless API containers and indexed SQL ready to scale vertically and via read replicas. |
| **D-20** | **Global Topology** | **Cloudflare Free Global Edge (Pages PWA + CDN + WAF + Turnstile) + Single Always-On Primary API/Postgres Region (~$5/mo)** | Multi-region read replicas on Day 1 (~$50+/mo); Enterprise AWS ECS/RDS (~$100+/mo); Sleeping $0 cold-start tiers | Delivers `<50ms` global UI load via Cloudflare's 300+ edge nodes, zero database cold-starts, and zero replication-lag bugs for **~$5/month**. Prefetched FYP batches mask cross-ocean API latency completely. |
| **D-21** | **Email Delivery** | **Resend Free Tier (3,000/mo, 100/day, $0) behind a 20-line `EmailProvider` adapter (AWS SES ready)** | Paid Postmark base plan on Day 1; Raw SMTP self-hosting | Passkey re-logins mean OTP emails are mostly used once per new user—so 100 emails/day covers ~80–100 daily signups for $0, with a 1-env-var switch to AWS SES ($0.10/1k emails) when viral growth hits. |
| **D-22** | **Observability & DR** | **Pino PII-Redacted JSON Logs + Sentry Free + Free Uptime Checks (`/healthz`) + Nightly Encrypted `pg_dump` to Cloudflare R2 Free Tier (10 GB)** | Paid APM suites (Datadog/New Relic); Unbacked single-volume DB | Enterprise-grade crash visibility, downtime paging, and off-provider encrypted disaster-recovery backups for **$0.00/month**. |

### 2.5 Developer Tooling & GitHub Engineering Workflow

| ID | Decision Area | Chosen Approach | Alternatives Rejected | Why This Wins |
| :--- | :--- | :--- | :--- | :--- |
| **D-23** | **Monorepo Tooling** | **Native `npm` Workspaces (`npm v11`) + `Biome` + `Vitest` + Docker Postgres 16** | `pnpm`/Turborepo + ESLint + Prettier + Jest | Zero extra global tools to install on Node 25 or CI; `Biome` replaces ~15 ESLint/Prettier packages with one `<100ms` binary (smaller supply-chain surface); native `package-lock.json` support in GitHub Dependabot. |
| **D-24** | **GitHub Repo Visibility** | **Private GitHub Monorepo** | Public Open-Source Repository | Keeps exact anti-spam regex filters, rate-limit keys, and FYP ranking weights confidential so bots cannot game them; 2,000 free GitHub Actions mins/mo easily covers ~2,600 fast CI runs/mo at **$0**. |
| **D-25** | **Branching & Quality Gate** | **Trunk-Based Protected `main` + Short-Lived PRs** gated by GitHub Actions CI (with live Postgres 16 service container) | GitFlow (`develop`/`release/*`); Direct unreviewed pushes to `main` | Prevents accidental force-pushes, secret leaks, or broken migrations while keeping solo velocity fast via lightweight squash-merged PRs. |
| **D-26** | **CD Release Trigger** | **Automated Continuous Deployment on Merge to `main`** (Cloudflare Pages PR previews + prod deploy; API deploy gated on green `ci.yml`) | Manual SSH/CLI deploys; Tag-only releases | Every merged PR ships cleanly and reproducibly with zero manual deployment toil and instant rollback via GitHub revert or Cloudflare/Railway deployment history. |

---

## 3. System Architecture & Request Flows

### 3.1 Global Production Topology

```mermaid
flowchart LR
    User["Global User (Mobile / Desktop PWA)"]
    CF["Cloudflare Global Edge (300+ PoPs) - WAF, DDoS, Turnstile, Pages Static PWA, OG Cache"]
    API["Stateless TS API Container (Fastify/Hono + pg-boss Worker)"]
    PG[("Managed Postgres 16+ (ACID Core + UNLOGGED Rate/OTP + Job Queue)")]
    R2[("Cloudflare R2 Free (Encrypted Nightly pg_dump)")]
    Email["EmailProvider Interface (Resend Free -> AWS SES)"]
    Mod["OpenAI omni-moderation-latest (Async Free Safety Check)"]
    Push["OS Web Push Gateways (Apple APNs / FCM VAPID)"]

    User -->|"HTTPS TLS 1.3"| CF
    CF -->|"Static Assets & Cached /p/:id"| User
    CF -->|"/api/v1/* JSON + Turnstile Token"| API
    API -->|"Connection Pool"| PG
    API -->|"6-Digit OTP"| Email
    API -->|"Async pg-boss Job"| Mod
    API -->|"Async VAPID Push"| Push
    API -->|"Nightly Encrypted Stream"| R2
```

---

## 4. Database Schema & Future-Proof Privacy Seams

All persistent state lives in **PostgreSQL 16+** with `pg_trgm` enabled for fast `@handle` search. IDs use **UUIDv7** (time-ordered 128-bit UUIDs: B-tree index locality as fast as `BIGSERIAL`, while preventing sequential ID enumeration attacks on `/p/:id` URLs).

### 4.1 Core Persistent Tables (`LOGGED`)

```sql
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- 1. USERS (Includes zero-cost v2 Private Account seam & GDPR lifecycle)
CREATE TABLE users (
    id                UUID PRIMARY KEY,
    handle            CITEXT NOT NULL UNIQUE CHECK (handle ~ '^[a-zA-Z0-9_]{3,20}$'),
    display_name      TEXT NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 40),
    bio               TEXT NOT NULL DEFAULT '' CHECK (octet_length(bio) <= 1024),
    email_cipher      BYTEA NOT NULL,
    email_hash        BYTEA NOT NULL UNIQUE,
    avatar_style      SMALLINT NOT NULL DEFAULT 0,
    avatar_seed       TEXT NOT NULL,
    is_private        BOOLEAN NOT NULL DEFAULT FALSE, -- v2 SEAM (locked FALSE in v1)
    role              TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'moderator', 'admin')),
    trust_tier        SMALLINT NOT NULL DEFAULT 0,
    follower_count    INTEGER NOT NULL DEFAULT 0,
    following_count   INTEGER NOT NULL DEFAULT 0,
    age_verified_at   TIMESTAMPTZ NOT NULL,
    jurisdiction_tier TEXT NOT NULL CHECK (jurisdiction_tier IN ('13_plus', '16_plus')),
    suspended_at      TIMESTAMPTZ,
    deleted_at        TIMESTAMPTZ,
    purge_after       TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_users_handle_trgm ON users USING GIN (handle gin_trgm_ops) WHERE deleted_at IS NULL;
CREATE INDEX idx_users_display_trgm ON users USING GIN (display_name gin_trgm_ops) WHERE deleted_at IS NULL;

-- 2. PASSKEYS (WebAuthn Credentials)
CREATE TABLE passkey_credentials (
    credential_id     BYTEA PRIMARY KEY,
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    public_key        BYTEA NOT NULL,
    sign_count        BIGINT NOT NULL DEFAULT 0,
    transports        TEXT[] NOT NULL DEFAULT '{}',
    device_label      TEXT NOT NULL DEFAULT 'Passkey',
    last_used_at      TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_passkeys_user ON passkey_credentials(user_id);

-- 3. OPAQUE SESSIONS
CREATE TABLE sessions (
    token_hash        BYTEA PRIMARY KEY,
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_secret       BYTEA NOT NULL,
    user_agent_short  TEXT,
    expires_at        TIMESTAMPTZ NOT NULL,
    last_active_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_sessions_user ON sessions(user_id);
CREATE INDEX idx_sessions_expiry ON sessions(expires_at);

-- 4. POSTS & NESTED REPLIES (Immutable 160-grapheme plain text)
CREATE TABLE posts (
    id                    UUID PRIMARY KEY,
    author_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    parent_post_id        UUID REFERENCES posts(id) ON DELETE SET NULL,
    root_post_id          UUID REFERENCES posts(id) ON DELETE SET NULL,
    reply_depth           SMALLINT NOT NULL DEFAULT 0 CHECK (reply_depth >= 0 AND reply_depth <= 32),
    content               TEXT NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 1024),
    grapheme_count        SMALLINT NOT NULL CHECK (grapheme_count BETWEEN 1 AND 160),
    like_count            INTEGER NOT NULL DEFAULT 0,
    reply_count           INTEGER NOT NULL DEFAULT 0,
    share_count           INTEGER NOT NULL DEFAULT 0,
    impression_count      INTEGER NOT NULL DEFAULT 0,
    meaningful_read_count INTEGER NOT NULL DEFAULT 0,
    moderation_state      TEXT NOT NULL DEFAULT 'clean'
                          CHECK (moderation_state IN ('clean', 'flagged', 'quarantined', 'removed')),
    deleted_at            TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_posts_fyp_candidates ON posts (created_at DESC)
    WHERE parent_post_id IS NULL AND deleted_at IS NULL AND moderation_state IN ('clean', 'flagged');
CREATE INDEX idx_posts_author_created ON posts (author_id, id DESC) WHERE parent_post_id IS NULL AND deleted_at IS NULL;
CREATE INDEX idx_posts_thread_root ON posts (root_post_id, id ASC) WHERE root_post_id IS NOT NULL;

-- 5. SOCIAL GRAPH (Follows with v2 'pending' status seam, Blocks, Mutes, Likes)
CREATE TABLE follows (
    follower_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    followee_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status            TEXT NOT NULL DEFAULT 'accepted' CHECK (status IN ('accepted', 'pending')), -- v2 SEAM
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (follower_id, followee_id),
    CHECK (follower_id <> followee_id)
);
CREATE INDEX idx_follows_followee ON follows (followee_id, status);

CREATE TABLE user_blocks (
    blocker_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    blocked_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (blocker_id, blocked_id)
);
CREATE INDEX idx_blocks_reverse ON user_blocks (blocked_id, blocker_id);

CREATE TABLE user_mutes (
    muter_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    muted_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (muter_id, muted_id)
);

CREATE TABLE likes (
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    post_id           UUID NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, post_id)
);
CREATE INDEX idx_likes_post ON likes (post_id);

-- 6. SEEN POSTS & DWELL TELEMETRY
CREATE TABLE seen_posts (
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    post_id           UUID NOT NULL,
    max_dwell_ms      INTEGER NOT NULL DEFAULT 0,
    seen_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, post_id)
);
CREATE INDEX idx_seen_posts_cleanup ON seen_posts (seen_at);

-- 7. NOTIFICATIONS, PUSH SUBSCRIPTIONS & REPORTS
CREATE TABLE notifications (
    id                UUID PRIMARY KEY,
    recipient_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    actor_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind              TEXT NOT NULL CHECK (kind IN ('like', 'reply', 'mention', 'follow')),
    post_id           UUID REFERENCES posts(id) ON DELETE CASCADE,
    read_at           TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_notifications_inbox ON notifications (recipient_id, id DESC);

CREATE TABLE push_subscriptions (
    id                UUID PRIMARY KEY,
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    endpoint          TEXT NOT NULL UNIQUE,
    p256dh_key        TEXT NOT NULL,
    auth_key          TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE reports (
    id                UUID PRIMARY KEY,
    reporter_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_post_id    UUID REFERENCES posts(id) ON DELETE SET NULL,
    target_user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    reason            TEXT NOT NULL CHECK (reason IN ('spam', 'harassment', 'hate', 'illegal_severe', 'self_harm', 'other')),
    ai_scores_json    JSONB,
    status            TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'actioned', 'dismissed')),
    resolved_by       UUID REFERENCES users(id),
    resolved_at       TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_reports_open ON reports (status, created_at ASC) WHERE status = 'open';
```

### 4.2 High-Speed Ephemeral Tables (`UNLOGGED`)

```sql
CREATE UNLOGGED TABLE email_otps (
    email_hash        BYTEA PRIMARY KEY,
    code_hash         BYTEA NOT NULL,
    attempt_count     SMALLINT NOT NULL DEFAULT 0,
    expires_at        TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNLOGGED TABLE webauthn_challenges (
    challenge_id      UUID PRIMARY KEY,
    user_id           UUID,
    challenge_bytes   BYTEA NOT NULL,
    purpose           TEXT NOT NULL CHECK (purpose IN ('register', 'authenticate')),
    expires_at        TIMESTAMPTZ NOT NULL
);

CREATE UNLOGGED TABLE rate_limit_counters (
    bucket_key        TEXT NOT NULL,
    window_start      TIMESTAMPTZ NOT NULL,
    hit_count         INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (bucket_key, window_start)
);
```

---

## 5. The "TikTok-Lite" SQL FYP Ranking Engine

1. **Dual-Tab Top Bar:** `Following` (pure reverse-chronological top-level cards from followed accounts) and `For You` (personalized unseen discovery cards).
2. **Two-Pool Batch Assembly (20 cards/batch):**
   - **Test Pool (4 cards = 20%):** Fresh clean posts (`<24h`, `impression_count < 100`) so 0-follower creators get fair exposure.
   - **Ranked Velocity Pool (16 cards = 80%):** Active posts scored by Bayesian-smoothed Engagement-per-Impression Ratio × Time Decay × Author Affinity:
     `Score = ((1*Reads + 3*Likes + 6*Replies + 8*Shares + 2.5) / (Impressions + 25)) * ((1 + Affinity) / (AgeHours + 2)^1.35)`
   - **Dwell Calibration:** Meaningful read = dwell between `max(1500ms, grapheme_count * 25ms)` and `15000ms`. Fast skips (`<800ms`) increment `Impressions` without incrementing `Reads`, naturally demoting low-quality posts.

---

## 6. Security Hardening, Moderation & Global Compliance

- **Text Sanitization:** `NFC` normalize -> strip control chars, bidi overrides, and `>3` stacked Zalgo combining marks -> validate `1..160` extended grapheme clusters (`Intl.Segmenter`) & `<=1024` UTF-8 bytes -> render via escaped React text nodes (`dir="auto"`), linking only `@[a-zA-Z0-9_]{3,20}` mentions.
- **Auth & Session Hardening:** 6-digit CSPRNG OTP (`HMAC-SHA256` hashed, 10-min TTL, max 5 guesses) -> `@simplewebauthn/server` Passkey enrollment -> opaque 256-bit token stored SHA-256 hashed in `sessions` via `__Host-session` (`HttpOnly; Secure; SameSite=Lax`) cookie + `Origin` check + `X-CSRF-Token` verification on all mutations.
- **PII Protection:** Emails encrypted at rest (`AES-256-GCM`) with blind HMAC index; rate-limit IP hashes salted daily and purged within 7 days.
- **Two-Stage Moderation:** Sync keyword/doxxing filter (`<1ms`) + Async `pg-boss` job calling OpenAI's free `omni-moderation-latest` classifier -> auto-quarantines severe violations and feeds a keyboard-driven `/admin` review queue with audit logs.
- **GDPR / DSA / COPPA:** `CF-IPCountry` 13+ (16+ EEA/UK) signup age gate, self-serve JSON export (`GET /api/v1/me/export`), and self-serve account deletion (`deleted_at` immediate hide + 14-day `pg-boss` hard purge).

---

## 7. GitHub Setup, Security Rulesets & CI/CD Pipeline

1. **Repository Settings Checklist (Once Remote Is Created):**
   - **Visibility:** Private repository.
   - **Code Security:** Enable **Secret Scanning** and **Push Protection** (blocks accidental credential commits before they reach GitHub).
   - **Pull Requests:** Enable **Allow Squash Merging** (default) and **Automatically delete head branches**.
   - **Branch Ruleset (`main`):** Block force-pushes, block branch deletion, require a Pull Request before merging, and require status check **`ci-gate`** to pass.
2. **Automated Workflows (`.github/`):**
   - **`.github/workflows/ci.yml`:** Triggers on `pull_request` and `push` to `main`. Boots an official `postgres:16-alpine` service container, runs `npm ci`, `npm run check` (`Biome` lint/format + `tsc --noEmit` across workspaces), `npm test` (`Vitest` unit + DB tests), `npm run build`, and `npm audit --audit-level=high`.
   - **`.github/dependabot.yml`:** Groups minor/patch `npm` and `github-actions` updates into **one weekly Monday PR** to eliminate update fatigue while surfacing high-severity security patches immediately.
3. **Zero-Secret Repo Policy & CD Handoff:**
   - Only `.env.example` is tracked in Git. Production runtime secrets (`DATABASE_URL`, `SESSION_PEPPER`, `EMAIL_ENCRYPTION_KEY`, `RESEND_API_KEY`, `TURNSTILE_SECRET_KEY`) live strictly inside Railway/Fly.io and Cloudflare Pages encrypted environment stores.
   - **Cloudflare Pages** watches the repo to build `apps/web` (generating preview URLs on every PR and deploying production on `main`).
   - **Railway / Fly.io** deploys `apps/api` automatically once the `ci.yml` workflow succeeds on `main`.

---

## 8. Phased Implementation Roadmap

1. **Milestone 1 — Foundation, GitHub CI & Shared Security Core:** TypeScript `npm` workspace monorepo (`apps/api` on Hono, `apps/web` on Vite React PWA, `packages/shared`), `Biome` + `Vitest`, `.github/workflows/ci.yml` + Dependabot, Docker Compose Postgres 16, shared 160-Grapheme/Unicode sanitizer + unit tests.
2. **Milestone 2 — Database, Auth & Passkeys:** Drizzle schema (logged + `UNLOGGED` + v2 privacy seams), `__Host-session` + CSRF, sliding rate limits, Turnstile, 6-digit OTP (`Resend` + `SES` adapter), and WebAuthn Passkeys.
3. **Milestone 3 — Core Social Graph, Posts & TikTok-Lite FYP API:** Immutable posts & nested reply threads (with tombstones), centralized visibility helper, likes/follows/blocks/mutes, `@handle` trigram search, OpenGraph `/og/p/:id`, batched dwell telemetry, and FYP SQL scorer.
4. **Milestone 4 — Trust, Safety, Notifications & Compliance Workers:** `pg-boss` workers for OpenAI `omni-moderation-latest`, Web Push VAPID notifications, 14-day GDPR hard purge, JSON export, and `/admin` triage endpoints.
5. **Milestone 5 — TikTok-Style Swipe PWA Frontend:** Full-screen 60fps snap-swipe card deck, right-hand thumb action rail, nested reply bottom-sheet drawer, procedural SVG avatars, 15-card prefetcher + `sendBeacon` telemetry, Passkey UI, and Service Worker.
6. **Milestone 6 — Production Hardening, Backup Cron & Global Launch:** Distroless/Alpine non-root `Dockerfile`, CSP/HSTS audit, nightly encrypted `pg_dump` to Cloudflare R2 Free, Playwright E2E suite, Cloudflare Pages + Railway/Fly.io deployment, and `/healthz` uptime monitoring.
