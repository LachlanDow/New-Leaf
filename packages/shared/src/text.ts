/**
 * Core 160-character Unicode validation, Zalgo/Bidi sanitization,
 * and plain-text @mention tokenization (strictly zero clickable external URLs).
 */

export const MAX_POST_GRAPHEMES = 160;
export const MAX_POST_UTF8_BYTES = 1024;
export const MAX_CONSECUTIVE_COMBINING_MARKS = 3;
export const MAX_CONSECUTIVE_NEWLINES = 3;

export const HANDLE_PATTERN = /^[a-zA-Z0-9_]{3,20}$/;

const graphemeSegmenter = new Intl.Segmenter('en', { granularity: 'grapheme' });
const utf8Encoder = new TextEncoder();

/**
 * Matches >3 consecutive Unicode combining marks (\p{M}) so Zalgo text bombs
 * cannot overflow vertical card bounds or crash mobile glyph renderers.
 */
const EXCESSIVE_COMBINING_MARKS_REGEX = /(\p{M}{3})\p{M}+/gu;

/**
 * Matches @handle mentions only when NOT part of an email address (e.g. user@example.com).
 */
const MENTION_TOKEN_REGEX = /(?<![a-zA-Z0-9_.+-])@([a-zA-Z0-9_]{3,20})(?![a-zA-Z0-9_])/g;

export type PostValidationErrorCode =
  | 'EMPTY_CONTENT'
  | 'FORBIDDEN_CHARACTERS'
  | 'TOO_MANY_GRAPHEMES'
  | 'TOO_MANY_BYTES';

export type PostValidationResult =
  | {
      ok: true;
      text: string;
      graphemeCount: number;
      byteLength: number;
      mentions: string[];
    }
  | {
      ok: false;
      code: PostValidationErrorCode;
      message: string;
      graphemeCount: number;
      byteLength: number;
    };

export type PostTextSegment =
  | { type: 'text'; value: string; offset: number }
  | { type: 'mention'; handle: string; raw: string; offset: number };

const isDisallowedControlCode = (code: number): boolean =>
  code <= 0x08 ||
  code === 0x0b ||
  code === 0x0c ||
  (code >= 0x0e && code <= 0x1f) ||
  (code >= 0x7f && code <= 0x9f);

const isBidiSpoofingOverrideCode = (code: number): boolean =>
  code === 0x061c ||
  code === 0x200e ||
  code === 0x200f ||
  (code >= 0x202a && code <= 0x202e) ||
  (code >= 0x2066 && code <= 0x2069);

/**
 * Detects ASCII/C1 control characters (excluding \n and \t) and Unicode Bidirectional
 * spoofing overrides (RLO/LRO/isolates used in UI text-direction spoofing attacks).
 */
const hasForbiddenControlOrBidiChars = (input: string): boolean => {
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (isDisallowedControlCode(code) || isBidiSpoofingOverrideCode(code)) {
      return true;
    }
  }
  return false;
};

const extractUniqueMentionHandles = (text: string): string[] => {
  const uniqueHandles = new Set<string>();
  for (const match of text.matchAll(MENTION_TOKEN_REGEX)) {
    const handle = match[1];
    if (handle) {
      uniqueHandles.add(handle.toLowerCase());
    }
  }
  return [...uniqueHandles];
};

/**
 * Counts human-perceived characters (Unicode Extended Grapheme Clusters).
 * Example: '👨‍👩‍👧‍👦' === 1 grapheme (instead of 11 UTF-16 code units).
 */
export const countGraphemes = (input: string): number => {
  if (input.length === 0) return 0;

  let count = 0;
  for (const _ of graphemeSegmenter.segment(input)) {
    count += 1;
  }
  return count;
};

/**
 * Normalizes, sanitizes, and validates a 160-character post or reply.
 */
export const sanitizeAndValidatePostText = (
  rawInput: string,
  maxGraphemes: number = MAX_POST_GRAPHEMES,
): PostValidationResult => {
  const normalized = rawInput.replace(/\r\n?/g, '\n').normalize('NFC');

  if (hasForbiddenControlOrBidiChars(normalized)) {
    return {
      ok: false,
      code: 'FORBIDDEN_CHARACTERS',
      message: 'Text contains unsupported control or bidirectional override characters.',
      graphemeCount: 0,
      byteLength: 0,
    };
  }

  const maxAllowedNewlines = '\n'.repeat(MAX_CONSECUTIVE_NEWLINES);
  const cleaned = normalized
    .replace(EXCESSIVE_COMBINING_MARKS_REGEX, '$1')
    .replace(/\n{4,}/g, maxAllowedNewlines)
    .trim();

  if (cleaned.length === 0) {
    return {
      ok: false,
      code: 'EMPTY_CONTENT',
      message: 'Post cannot be empty.',
      graphemeCount: 0,
      byteLength: 0,
    };
  }

  const graphemeCount = countGraphemes(cleaned);
  const byteLength = utf8Encoder.encode(cleaned).byteLength;

  if (graphemeCount > maxGraphemes) {
    return {
      ok: false,
      code: 'TOO_MANY_GRAPHEMES',
      message: `Post exceeds the ${maxGraphemes}-character limit (${graphemeCount}/${maxGraphemes}).`,
      graphemeCount,
      byteLength,
    };
  }

  if (byteLength > MAX_POST_UTF8_BYTES) {
    return {
      ok: false,
      code: 'TOO_MANY_BYTES',
      message: `Post exceeds maximum UTF-8 byte allowance (${byteLength}/${MAX_POST_UTF8_BYTES}).`,
      graphemeCount,
      byteLength,
    };
  }

  return {
    ok: true,
    text: cleaned,
    graphemeCount,
    byteLength,
    mentions: extractUniqueMentionHandles(cleaned),
  };
};

/**
 * Splits validated post text into plain-text and @mention segments for safe React rendering.
 * External URLs and HTML-like strings remain inert plain-text segments.
 */
export const tokenizePostSegments = (text: string): PostTextSegment[] => {
  if (text.length === 0) return [];

  const segments: PostTextSegment[] = [];
  let cursor = 0;

  for (const match of text.matchAll(MENTION_TOKEN_REGEX)) {
    const matchStart = match.index ?? 0;
    const rawMention = match[0];
    const handle = match[1];
    if (!handle) continue;

    if (matchStart > cursor) {
      segments.push({
        type: 'text',
        value: text.slice(cursor, matchStart),
        offset: cursor,
      });
    }

    segments.push({
      type: 'mention',
      handle: handle.toLowerCase(),
      raw: rawMention,
      offset: matchStart,
    });
    cursor = matchStart + rawMention.length;
  }

  if (cursor < text.length) {
    segments.push({
      type: 'text',
      value: text.slice(cursor),
      offset: cursor,
    });
  }

  return segments;
};

/**
 * Evaluates whether a card view qualifies as a "meaningful read" for the TikTok-Lite FYP engine.
 * Fast skips (<1.5s) return false; idle open screens (>15s) are excluded from gaming dwell.
 */
export const isMeaningfulRead = (dwellMs: number, graphemeCount: number): boolean => {
  if (!Number.isFinite(dwellMs) || dwellMs <= 0) return false;

  const minReadThresholdMs = Math.max(1500, graphemeCount * 25);
  return dwellMs >= minReadThresholdMs && dwellMs <= 15_000;
};
