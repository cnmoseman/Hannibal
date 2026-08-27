import { describe, it, expect } from 'vitest';
import { disclosureRegionId, isActivationKey } from './disclosure';

describe('disclosureRegionId', () => {
  it('derives a stable region id from a base id', () => {
    expect(disclosureRegionId('posture-main')).toBe('posture-main-region');
    expect(disclosureRegionId(':r7:')).toBe(':r7:-region');
  });

  it('is a pure function of its input (aria-controls always matches the region)', () => {
    const base = 'tools-cat-Recon';
    expect(disclosureRegionId(base)).toBe(disclosureRegionId(base));
  });
});

describe('isActivationKey', () => {
  it('is true for Enter and Space (both spellings)', () => {
    expect(isActivationKey('Enter')).toBe(true);
    expect(isActivationKey(' ')).toBe(true);       // modern key value for the spacebar
    expect(isActivationKey('Spacebar')).toBe(true); // legacy value
  });

  it('is false for other keys', () => {
    expect(isActivationKey('Tab')).toBe(false);
    expect(isActivationKey('Escape')).toBe(false);
    expect(isActivationKey('ArrowDown')).toBe(false);
    expect(isActivationKey('a')).toBe(false);
    expect(isActivationKey('')).toBe(false);
  });
});
