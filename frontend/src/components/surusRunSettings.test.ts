import { describe, expect, it } from 'vitest';
import { capsSummary } from './SurusRunSettings';
import { RECON_CAP_FIELDS, toShown } from './ReconAutonomySettings';

describe('Surus run settings', () => {
  it('summarises the caps in one line', () => {
    expect(capsSummary({
      time_cap_secs: 3600, max_hosts: 500, max_requests: 5000,
      max_consecutive_failures: 5, max_api_calls: 5000,
    })).toBe('1h · 500 hosts · 5000 requests · 5000 API calls · 5 failures');
  });

  it('shows the time cap in minutes and stores it in seconds', () => {
    const time = RECON_CAP_FIELDS.find(f => f.key === 'time_cap_secs')!;
    expect(time.scale).toBe(60);
    expect(toShown(time, 3600)).toBe(60);
    expect(toShown(time, 90)).toBe(2);           // a legacy non-minute value rounds
    expect(toShown(time, 60)).toBe(1);
    expect(time.max * time.scale!).toBe(86400);   // same ceiling as the server clamp
    expect(toShown({}, 500)).toBe(500);          // unscaled caps are shown as stored
  });

  it('edits all five run caps with the server ranges', () => {
    expect(RECON_CAP_FIELDS.map(f => [f.key, f.min, f.max])).toEqual([
      ['time_cap_secs', 1, 1440],
      ['max_hosts', 1, 10000],
      ['max_requests', 1, 1000000],
      ['max_consecutive_failures', 1, 100],
      ['max_api_calls', 1, 100000],
    ]);
  });
});
