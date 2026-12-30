import { z } from 'zod';
import { HANDLE_PATTERN, MAX_POST_GRAPHEMES, sanitizeAndValidatePostText } from './text.js';
import { isValidUuid } from './uuid.js';

export const uuidSchema = z.string().refine(isValidUuid, {
  message: 'Invalid UUID identifier.',
});

export const handleSchema = z
  .string()
  .trim()
  .regex(HANDLE_PATTERN, 'Handle must be 3–20 characters using letters, numbers, or underscores.');

export const displayNameSchema = z
  .string()
  .trim()
  .min(1, 'Display name is required.')
  .max(40, 'Display name must be 40 characters or fewer.');

export const postContentSchema = z.string().superRefine((raw, ctx) => {
  const result = sanitizeAndValidatePostText(raw, MAX_POST_GRAPHEMES);
  if (!result.ok) {
    ctx.addIssue({
      code: 'custom',
      message: result.message,
    });
  }
});

export const bioSchema = z.string().superRefine((raw, ctx) => {
  if (raw.trim().length === 0) return;
  const result = sanitizeAndValidatePostText(raw, MAX_POST_GRAPHEMES);
  if (!result.ok) {
    ctx.addIssue({
      code: 'custom',
      message: result.message,
    });
  }
});

export const jurisdictionTierSchema = z.enum(['13_plus', '16_plus']);
export const userRoleSchema = z.enum(['user', 'moderator', 'admin']);
export const followStatusSchema = z.enum(['accepted', 'pending']);
export const postModerationStateSchema = z.enum(['clean', 'flagged', 'quarantined', 'removed']);
export const moderationRuleKindSchema = z.enum([
  'keyword',
  'regex',
  'disposable_domain',
  'reserved_handle',
]);
export const moderationRuleActionSchema = z.enum(['block', 'flag', 'quarantine']);

export const createPostRequestSchema = z.object({
  content: postContentSchema,
  parentPostId: uuidSchema.optional(),
});

export const otpRequestSchema = z.object({
  email: z.string().trim().email('Valid email address is required.').max(254),
  turnstileToken: z.string().min(1, 'Bot verification token is required.').max(4096),
  birthYear: z.number().int().min(1900).max(2100).optional(),
  birthMonth: z.number().int().min(1).max(12).optional(),
});

export const otpVerifySchema = z.object({
  email: z.string().trim().email('Valid email address is required.').max(254),
  code: z
    .string()
    .trim()
    .regex(/^\d{6}$/, 'Verification code must be exactly 6 digits.'),
  birthYear: z.number().int().min(1900).max(2100).optional(),
  birthMonth: z.number().int().min(1).max(12).optional(),
  handle: handleSchema.optional(),
  displayName: displayNameSchema.optional(),
});

export const base64UrlSchema = z
  .string()
  .min(1)
  .max(16_384)
  .regex(/^[A-Za-z0-9_-]+$/, 'Invalid base64url string.');

export const authenticatorAttachmentSchema = z.enum(['cross-platform', 'platform']);

export const registrationResponseJsonSchema = z.object({
  id: base64UrlSchema,
  rawId: base64UrlSchema,
  type: z.literal('public-key'),
  authenticatorAttachment: authenticatorAttachmentSchema.optional(),
  clientExtensionResults: z.record(z.string(), z.unknown()).default({}),
  response: z.object({
    clientDataJSON: base64UrlSchema,
    attestationObject: base64UrlSchema,
    authenticatorData: base64UrlSchema.optional(),
    transports: z.array(z.string().min(1).max(32)).max(8).optional(),
    publicKeyAlgorithm: z.number().int().optional(),
    publicKey: base64UrlSchema.optional(),
  }),
});

export const authenticationResponseJsonSchema = z.object({
  id: base64UrlSchema,
  rawId: base64UrlSchema,
  type: z.literal('public-key'),
  authenticatorAttachment: authenticatorAttachmentSchema.optional(),
  clientExtensionResults: z.record(z.string(), z.unknown()).default({}),
  response: z.object({
    clientDataJSON: base64UrlSchema,
    authenticatorData: base64UrlSchema,
    signature: base64UrlSchema,
    userHandle: base64UrlSchema.optional(),
  }),
});

export const passkeyRegisterVerifySchema = z.object({
  challengeId: uuidSchema,
  deviceLabel: z.string().trim().min(1).max(64).optional(),
  response: registrationResponseJsonSchema,
});

export const passkeyAuthenticateOptionsSchema = z.object({
  handle: handleSchema.optional(),
});

export const passkeyAuthenticateVerifySchema = z.object({
  challengeId: uuidSchema,
  response: authenticationResponseJsonSchema,
});

export const updateProfileSchema = z.object({
  handle: handleSchema.optional(),
  displayName: displayNameSchema.optional(),
  bio: bioSchema.optional(),
  avatarStyle: z.number().int().min(0).max(15).optional(),
});

export const fypTelemetryItemSchema = z.object({
  postId: uuidSchema,
  dwellMs: z.number().int().min(0).max(60_000),
});

export const fypTelemetryBatchSchema = z.object({
  items: z.array(fypTelemetryItemSchema).min(1).max(25),
});

export const reportReasonSchema = z.enum([
  'spam',
  'harassment',
  'hate',
  'illegal_severe',
  'self_harm',
  'other',
]);

export const createReportSchema = z.object({
  targetUserId: uuidSchema,
  targetPostId: uuidSchema.optional(),
  reason: reportReasonSchema,
});

export type CreatePostRequest = z.infer<typeof createPostRequestSchema>;
export type OtpRequest = z.infer<typeof otpRequestSchema>;
export type OtpVerifyRequest = z.infer<typeof otpVerifySchema>;
export type PasskeyRegisterVerifyRequest = z.infer<typeof passkeyRegisterVerifySchema>;
export type PasskeyAuthenticateOptionsRequest = z.infer<typeof passkeyAuthenticateOptionsSchema>;
export type PasskeyAuthenticateVerifyRequest = z.infer<typeof passkeyAuthenticateVerifySchema>;
export type UpdateProfileRequest = z.infer<typeof updateProfileSchema>;
export type FypTelemetryBatch = z.infer<typeof fypTelemetryBatchSchema>;
export type CreateReportRequest = z.infer<typeof createReportSchema>;
