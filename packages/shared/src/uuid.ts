/**
 * Zero-dependency RFC 9562 UUIDv7 generator using standard Web Crypto CSPRNG.
 * Provides time-ordered B-tree locality in Postgres without exposing sequential integer IDs.
 */

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const HEX_TABLE: string[] = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));

const write48BitTimestamp = (bytes: Uint8Array, timestampMs: number): void => {
  const timestamp = BigInt(Math.max(0, Math.trunc(timestampMs)));
  bytes[0] = Number((timestamp >> 40n) & 0xffn);
  bytes[1] = Number((timestamp >> 32n) & 0xffn);
  bytes[2] = Number((timestamp >> 24n) & 0xffn);
  bytes[3] = Number((timestamp >> 16n) & 0xffn);
  bytes[4] = Number((timestamp >> 8n) & 0xffn);
  bytes[5] = Number(timestamp & 0xffn);
};

const formatUuidBytes = (bytes: Uint8Array): string => {
  const hexAt = (index: number): string => HEX_TABLE[bytes[index] ?? 0] ?? '00';

  const part1 = `${hexAt(0)}${hexAt(1)}${hexAt(2)}${hexAt(3)}`;
  const part2 = `${hexAt(4)}${hexAt(5)}`;
  const part3 = `${hexAt(6)}${hexAt(7)}`;
  const part4 = `${hexAt(8)}${hexAt(9)}`;
  const part5 = `${hexAt(10)}${hexAt(11)}${hexAt(12)}${hexAt(13)}${hexAt(14)}${hexAt(15)}`;

  return `${part1}-${part2}-${part3}-${part4}-${part5}`;
};

export const generateUuidV7 = (nowMs: number = Date.now()): string => {
  const randomBytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(randomBytes);

  write48BitTimestamp(randomBytes, nowMs);

  // Set RFC 9562 Version 7 (0111xxxx) and Variant (10xxxxxx) bits
  randomBytes[6] = ((randomBytes[6] ?? 0) & 0x0f) | 0x70;
  randomBytes[8] = ((randomBytes[8] ?? 0) & 0x3f) | 0x80;

  return formatUuidBytes(randomBytes);
};

export const isValidUuid = (value: string): boolean => UUID_REGEX.test(value);
