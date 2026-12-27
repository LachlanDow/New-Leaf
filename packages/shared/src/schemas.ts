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

export const createPostRequestSchema = z.object({
  content: postContentSchema,
  parentPostId: uuidSchema.optional(),
});

export const otpRequestSchema = z.object({
  email: z.string().trim().email('Valid email address is required.').max(254),
  turnstileToken: z.string().min(1, 'Bot verification token is required.').max(4096),
  birthYear: z.number().int().min(1900).max(new Date().getUTCFullYear()).optional(),
  birthMonth: z.number().int().min(1).max(12).optional(),
});

export const otpVerifySchema = z.object({
  email: z.string().trim().email().max(254),
  code: z
    .string()
    .trim()
    .regex(/^\d{6}$/, 'Verification code must be exactly 6 digits.'),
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
export type FypTelemetryBatch = z.infer<typeof fypTelemetryBatchSchema>;
export type CreateReportRequest = z.infer<typeof createReportSchema>;
