# Chirp160 — Ultra-Simple, Secure 160-Character Social PWA

A worldwide-ready, minimalist text microblogging PWA combining **early Twitter's 160-character pure-text constraint** with **TikTok's full-screen vertical card swipe UX and engagement-velocity discovery engine**.

See [PLAN.md](./PLAN.md) for the complete 26-item Architectural Decision Register, Postgres schema, FYP ranking math, security hardening blueprint, and ~$5/month production deployment topology.

---

## Monorepo Structure

- `packages/shared` (`@chirp160/shared`): Isomorphic TypeScript security & validation core — 160-Grapheme `Intl.Segmenter` counter, Zalgo/Bidi/control-character sanitizer, `@mention` plain-text tokenizer (zero external clickable links), UUIDv7 generator, and shared Zod API schemas.
- `apps/api` (`@chirp160/api`): Stateless Node.js + Hono TypeScript API server with strict security headers, health checks, and end-to-end RPC types.
- `apps/web` (`@chirp160/web`): React 19 + Vite Progressive Web App shell consuming `@chirp160/shared` and Hono RPC types.

---

## Local Quickstart

```bash
# 1. Copy local environment template
cp .env.example .env

# 2. Start local Postgres 16 (bound strictly to 127.0.0.1:5432)
npm run dev:db

# 3. Install workspace dependencies
npm install

# 4. Run lint, strict TypeScript check, security unit tests, and production builds
npm run check
npm test
npm run build
```

---

## GitHub Repository Setup Checklist (5 Minutes)

1. **Create a Private Repository** on GitHub (do *not* initialize with a README/license so your local history pushes cleanly).
2. **Enable GitHub Security Features** (`Settings -> Advanced Security`):
   - Enable **Secret scanning** and **Push protection**.
   - Enable **Dependabot alerts** and **Dependabot security updates** (`.github/dependabot.yml` groups routine updates into one weekly Monday PR).
3. **Configure Pull Request Settings** (`Settings -> General`):
   - Enable **Allow squash merging** (default) and **Automatically delete head branches**.
4. **Add Branch Protection Ruleset for `main`** (`Settings -> Rules -> Rulesets -> New branch ruleset`):
   - Target branch: `Default branch (main)`
   - Check **Restrict deletions** and **Block force pushes**
   - Check **Require a pull request before merging**
   - Check **Require status checks to pass** -> add **`ci-gate`** (from `.github/workflows/ci.yml`)
5. **Link & Push Initial Commit:**
   ```bash
   git remote add origin git@github.com:<YOUR_GITHUB_USER>/<YOUR_REPO_NAME>.git
   git add .
   git commit -m "chore: initialize milestone 1 monorepo, shared security core, and CI gate"
   git push -u origin main
   ```
