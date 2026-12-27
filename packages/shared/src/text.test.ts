import { describe, expect, it } from 'vitest';
import { createPostRequestSchema, fypTelemetryBatchSchema, otpVerifySchema } from './schemas.js';
import {
  countGraphemes,
  isMeaningfulRead,
  sanitizeAndValidatePostText,
  tokenizePostSegments,
} from './text.js';
import { generateUuidV7, isValidUuid } from './uuid.js';

describe('@chirp160/shared — 160-Grapheme & Internationalization Rules', () => {
  it('counts multi-codepoint ZWJ family emojis and flags as 1 grapheme each', () => {
    // '👨‍👩‍👧‍👦' is 11 UTF-16 code units in JS `.length`, but 1 human character!
    expect('👨‍👩‍👧‍👦'.length).toBe(11);
    expect(countGraphemes('👨‍👩‍👧‍👦')).toBe(1);
    expect(countGraphemes('🇦🇺👋🏽🇯🇵')).toBe(3);

    const emojiPost = '👨‍👩‍👧‍👦'.repeat(160);
    // Wait: 160 * 25 UTF-8 bytes = 4,000 bytes, exceeding the 1,024-byte anti-abuse cap!
    const hugeByteEmoji = sanitizeAndValidatePostText(emojiPost);
    expect(hugeByteEmoji.ok).toBe(false);
    if (!hugeByteEmoji.ok) {
      expect(hugeByteEmoji.code).toBe('TOO_MANY_BYTES');
    }

    // Standard mixed emoji + text post of 160 graphemes passes cleanly
    const realistic160 = `${'a'.repeat(157)}👨‍👩‍👧‍👦🇦🇺👋🏽`;
    const validResult = sanitizeAndValidatePostText(realistic160);
    expect(validResult.ok).toBe(true);
    if (validResult.ok) {
      expect(validResult.graphemeCount).toBe(160);
    }
  });

  it('supports 160 characters across CJK (Japanese) and RTL (Arabic) scripts', () => {
    const japanese = '静かな朝にコーヒーを飲みながら短い言葉を共有するシンプルな場所。'.repeat(5); // 160 chars
    expect(countGraphemes(japanese)).toBe(160);
    const jaRes = sanitizeAndValidatePostText(japanese);
    expect(jaRes.ok).toBe(true);

    const arabic = 'مرحبا بالعالم في منصة النصوص القصيرة والبسيطة والآمنة للجميع';
    const arRes = sanitizeAndValidatePostText(arabic);
    expect(arRes.ok).toBe(true);
    if (arRes.ok) {
      expect(arRes.graphemeCount).toBe(countGraphemes(arabic));
    }
  });

  it('enforces exact 1..160 grapheme boundaries', () => {
    expect(sanitizeAndValidatePostText('   \n\t  ').ok).toBe(false);
    expect(sanitizeAndValidatePostText('x'.repeat(160)).ok).toBe(true);

    const tooLong = sanitizeAndValidatePostText('x'.repeat(161));
    expect(tooLong.ok).toBe(false);
    if (!tooLong.ok) {
      expect(tooLong.code).toBe('TOO_MANY_GRAPHEMES');
      expect(tooLong.graphemeCount).toBe(161);
    }
  });
});

describe('@chirp160/shared — Security Sanitization & Anti-Abuse Invariants', () => {
  it('rejects ASCII control characters and Bidirectional Trojan-Source overrides', () => {
    const nullByte = sanitizeAndValidatePostText('hello\u0000world');
    expect(nullByte.ok).toBe(false);
    if (!nullByte.ok) expect(nullByte.code).toBe('FORBIDDEN_CHARACTERS');

    const bidiOverride = sanitizeAndValidatePostText('safe \u202Etxt.exe');
    expect(bidiOverride.ok).toBe(false);
    if (!bidiOverride.ok) expect(bidiOverride.code).toBe('FORBIDDEN_CHARACTERS');
  });

  it('defangs Zalgo combining-mark stacking bombs and vertical newline floods', () => {
    const zalgoBomb = `H${'\u0300'.repeat(150)}i${'\n'.repeat(20)}there`;
    const res = sanitizeAndValidatePostText(zalgoBomb);
    expect(res.ok).toBe(true);
    if (res.ok) {
      // Trimmed to at most 3 combining marks on 'H' and max 3 consecutive newlines
      expect(res.text).toBe(`H${'\u0300'.repeat(3)}i\n\n\nthere`);
    }
  });

  it('tokenizes @mentions while keeping external URLs, emails, and HTML inert plain text', () => {
    const sample =
      'Hey @Alice_1 and @bob99! Email me at test@example.com or visit https://evil.test <script>alert(1)</script>';
    const validated = sanitizeAndValidatePostText(sample);
    // 106 chars, valid plain text
    expect(validated.ok).toBe(true);
    if (validated.ok) {
      expect(validated.mentions).toEqual(['alice_1', 'bob99']);
    }

    const segments = tokenizePostSegments(sample);
    expect(segments).toEqual([
      { type: 'text', value: 'Hey ', offset: 0 },
      { type: 'mention', handle: 'alice_1', raw: '@Alice_1', offset: 4 },
      { type: 'text', value: ' and ', offset: 12 },
      { type: 'mention', handle: 'bob99', raw: '@bob99', offset: 17 },
      {
        type: 'text',
        value:
          '! Email me at test@example.com or visit https://evil.test <script>alert(1)</script>',
        offset: 23,
      },
    ]);
  });
});

describe('@chirp160/shared — UUIDv7, FYP Dwell Calibration & Zod DTOs', () => {
  it('generates RFC 9562 time-ordered UUIDv7 identifiers', () => {
    const idEarly = generateUuidV7(1_700_000_000_000);
    const idLater = generateUuidV7(1_700_000_005_000);

    expect(isValidUuid(idEarly)).toBe(true);
    expect(isValidUuid(idLater)).toBe(true);
    expect(idEarly[14]).toBe('7'); // UUID version 7 nibble
    expect(idEarly < idLater).toBe(true); // Lexicographical chronological order
  });

  it('evaluates meaningful read dwell windows accurately', () => {
    expect(isMeaningfulRead(450, 80)).toBe(false); // Fast skip
    expect(isMeaningfulRead(2200, 80)).toBe(true); // 80 * 25ms = 2000ms threshold met
    expect(isMeaningfulRead(25_000, 80)).toBe(false); // Phone left idle > 15s excluded
  });

  it('validates API DTO schemas strictly', () => {
    expect(otpVerifySchema.safeParse({ email: 'a@b.co', code: '049182' }).success).toBe(true);
    expect(otpVerifySchema.safeParse({ email: 'a@b.co', code: '12ab56' }).success).toBe(false);

    expect(createPostRequestSchema.safeParse({ content: 'Hello 160 world!' }).success).toBe(true);
    expect(createPostRequestSchema.safeParse({ content: 'x'.repeat(161) }).success).toBe(false);

    const postId = generateUuidV7();
    expect(fypTelemetryBatchSchema.safeParse({ items: [{ postId, dwellMs: 3200 }] }).success).toBe(
      true,
    );
  });
});
