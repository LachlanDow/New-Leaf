import { describe, expect, it } from 'vitest';
import { resolveJurisdictionTier, verifyMinimumAge } from './age.js';

describe('@newleaf/shared — Jurisdiction Age Gate (GDPR / UK OSA / COPPA)', () => {
  const fixedNow = new Date('2026-06-15T12:00:00.000Z');

  it('classifies EEA and UK countries as 16_plus and others as 13_plus', () => {
    expect(resolveJurisdictionTier('DE')).toBe('16_plus');
    expect(resolveJurisdictionTier('gb')).toBe('16_plus');
    expect(resolveJurisdictionTier('FR')).toBe('16_plus');
    expect(resolveJurisdictionTier('NO')).toBe('16_plus');
    expect(resolveJurisdictionTier('US')).toBe('13_plus');
    expect(resolveJurisdictionTier('AU')).toBe('13_plus');
    expect(resolveJurisdictionTier(undefined)).toBe('13_plus');
  });

  it('enforces 13+ outside EEA/UK with conservative month boundary handling', () => {
    // Turned 13 in May 2026 -> allowed in June 2026
    expect(
      verifyMinimumAge({
        birthYear: 2013,
        birthMonth: 5,
        countryCode: 'US',
        now: fixedNow,
      }),
    ).toEqual({
      allowed: true,
      minimumAge: 13,
      jurisdictionTier: '13_plus',
    });

    // Born June 2013 (exact day unknown in June 2026) -> conservatively denied
    expect(
      verifyMinimumAge({
        birthYear: 2013,
        birthMonth: 6,
        countryCode: 'US',
        now: fixedNow,
      }).allowed,
    ).toBe(false);

    // Omitted birthMonth defaults to December -> 2013 denied in June 2026, 2012 allowed
    expect(
      verifyMinimumAge({
        birthYear: 2013,
        countryCode: 'US',
        now: fixedNow,
      }).allowed,
    ).toBe(false);
    expect(
      verifyMinimumAge({
        birthYear: 2012,
        countryCode: 'US',
        now: fixedNow,
      }).allowed,
    ).toBe(true);
  });

  it('enforces 16+ inside EEA/UK', () => {
    // 15-year-old allowed in US, denied in Germany
    expect(
      verifyMinimumAge({
        birthYear: 2011,
        birthMonth: 1,
        countryCode: 'US',
        now: fixedNow,
      }).allowed,
    ).toBe(true);

    expect(
      verifyMinimumAge({
        birthYear: 2011,
        birthMonth: 1,
        countryCode: 'DE',
        now: fixedNow,
      }),
    ).toEqual({
      allowed: false,
      minimumAge: 16,
      jurisdictionTier: '16_plus',
    });

    // 16+ (born May 2010) allowed in Germany in June 2026
    expect(
      verifyMinimumAge({
        birthYear: 2010,
        birthMonth: 5,
        countryCode: 'DE',
        now: fixedNow,
      }).allowed,
    ).toBe(true);
  });
});
