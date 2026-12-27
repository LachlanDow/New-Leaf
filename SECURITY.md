# Security Policy

## Core Security Invariants

1. **Zero Binary Uploads:** The platform accepts 0 user-uploaded files (including avatars, which are deterministic procedural/color vectors).
2. **Zero Clickable External Links in Posts:** Post content is rendered strictly as escaped plain text (`dir="auto"`), tokenizing only validated internal `@handle` mentions (`^[a-zA-Z0-9_]{3,20}$`).
3. **160 Extended Grapheme Clusters & Byte Cap:** All post/reply inputs are NFC-normalized, stripped of control characters, bidirectional spoofing overrides, and excessive stacked combining marks (Zalgo), and capped at `1..160` Unicode grapheme clusters (`<= 1024` UTF-8 bytes).
4. **Passwordless & Phishing-Resistant Auth:** 6-digit CSPRNG Email OTP (HMAC-SHA256 hashed, max 5 guesses) upgrading into WebAuthn Passkeys, backed by opaque server-side sessions in `__Host-session` (`HttpOnly; Secure; SameSite=Lax`) cookies with `Origin` + `X-CSRF-Token` enforcement.
5. **No Secrets in Git:** Only `.env.example` is tracked. GitHub Secret Scanning and Push Protection must remain enabled on the repository.
