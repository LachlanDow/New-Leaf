/**
 * Jurisdiction-aware age gate helper (GDPR / UK OSA / COPPA baseline, PLAN.md D-16).
 * - EEA + UK (`CF-IPCountry`): 16+ (`16_plus`)
 * - Rest of world: 13+ (`13_plus`)
 */

export type JurisdictionTier = '13_plus' | '16_plus';

/**
 * ISO 3166-1 alpha-2 country codes requiring the 16+ statutory youth-consent threshold
 * (27 EU Member States + 3 EEA EFTA states + United Kingdom).
 */
export const EEA_AND_UK_COUNTRY_CODES: ReadonlySet<string> = new Set([
  'AT',
  'BE',
  'BG',
  'HR',
  'CY',
  'CZ',
  'DK',
  'EE',
  'FI',
  'FR',
  'DE',
  'GR',
  'HU',
  'IS',
  'IE',
  'IT',
  'LV',
  'LI',
  'LT',
  'LU',
  'MT',
  'NL',
  'NO',
  'PL',
  'PT',
  'RO',
  'SK',
  'SI',
  'ES',
  'SE',
  'GB',
  'UK',
]);

export const resolveJurisdictionTier = (countryCode?: string | null): JurisdictionTier => {
  if (!countryCode) return '13_plus';

  const normalizedCountry = countryCode.trim().toUpperCase();
  return EEA_AND_UK_COUNTRY_CODES.has(normalizedCountry) ? '16_plus' : '13_plus';
};

export const minimumAgeForTier = (tier: JurisdictionTier): 13 | 16 =>
  tier === '16_plus' ? 16 : 13;

export interface AgeVerificationInput {
  birthYear: number;
  birthMonth?: number | undefined;
  countryCode?: string | null | undefined;
  now?: Date | undefined;
}

export interface AgeVerificationResult {
  allowed: boolean;
  minimumAge: 13 | 16;
  jurisdictionTier: JurisdictionTier;
}

const isValidBirthYearAndMonth = (
  birthYear: number,
  birthMonth: number,
  currentYear: number,
): boolean =>
  Number.isInteger(birthYear) &&
  birthYear >= 1900 &&
  birthYear <= currentYear &&
  Number.isInteger(birthMonth) &&
  birthMonth >= 1 &&
  birthMonth <= 12;

/**
 * Conservatively evaluates whether a user meets the minimum statutory age for their jurisdiction.
 * For data minimization we only collect birth year + optional birth month (never exact birth date):
 * - When `birthMonth` is omitted, defaults to December (12) so minors are never overestimated.
 * - On the exact boundary year, requires `currentMonth > birthMonth` so someone turning 13/16
 *   later in the current month is not admitted early.
 */
export const verifyMinimumAge = (input: AgeVerificationInput): AgeVerificationResult => {
  const jurisdictionTier = resolveJurisdictionTier(input.countryCode);
  const minimumAge = minimumAgeForTier(jurisdictionTier);
  const now = input.now ?? new Date();

  const currentYear = now.getUTCFullYear();
  const currentMonth = now.getUTCMonth() + 1; // 1..12
  const conservativeBirthMonth = input.birthMonth ?? 12;

  if (!isValidBirthYearAndMonth(input.birthYear, conservativeBirthMonth, currentYear)) {
    return { allowed: false, minimumAge, jurisdictionTier };
  }

  const yearsElapsed = currentYear - input.birthYear;
  const isClearlyOlder = yearsElapsed > minimumAge;
  const hasPassedBirthMonthThisYear =
    yearsElapsed === minimumAge && currentMonth > conservativeBirthMonth;

  return {
    allowed: isClearlyOlder || hasPassedBirthMonthThisYear,
    minimumAge,
    jurisdictionTier,
  };
};
