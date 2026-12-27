## Summary

- What changed and why:

## Security & Simplicity Checklist

- [ ] No raw HTML rendering (`dangerouslySetInnerHTML`), unvalidated external clickable URLs, or binary upload paths introduced
- [ ] All user text passes through `@chirp160/shared` 160-grapheme & Zalgo/control-char validation
- [ ] Any post/user read queries respect the centralized visibility helper (ready for blocks + v2 private accounts)
- [ ] Database schema changes (if any) are backward-compatible and additive
- [ ] No secrets or environment credentials committed (`npm run check` & `npm test` pass locally)
