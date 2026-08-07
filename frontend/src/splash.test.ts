import { describe, it, expect, afterEach } from 'vitest';
import { shouldShowSplash } from './components/Splash';

// shouldShowSplash reads window.location.search + localStorage; stub both (node env).
function withIntro(search: string, splashSeen = false): boolean {
  (globalThis as unknown as { window: unknown }).window = { location: { search } };
  (globalThis as unknown as { localStorage: unknown }).localStorage = {
    getItem: (k: string) => (k === 'redteam.splashSeen' && splashSeen ? '1' : null),
    setItem: () => {}, removeItem: () => {}, clear: () => {}, key: () => null, length: 0,
  };
  return shouldShowSplash();
}

afterEach(() => {
  delete (globalThis as unknown as { window?: unknown }).window;
  delete (globalThis as unknown as { localStorage?: unknown }).localStorage;
});

describe('shouldShowSplash — ?intro= off-switch', () => {
  it('skips the intro for off-values (overriding the ALWAYS_SHOW testing flag)', () => {
    for (const v of ['off', 'no', '0', 'false', 'none', 'skip']) {
      expect(withIntro(`?intro=${v}`)).toBe(false);
    }
  });

  it('is case-insensitive for off-values', () => {
    expect(withIntro('?intro=OFF')).toBe(false);
    expect(withIntro('?intro=No')).toBe(false);
  });

  it('still shows the intro for a real variant or any other value', () => {
    expect(withIntro('?intro=boot')).toBe(true);
    expect(withIntro('?intro=yes')).toBe(true);
    expect(withIntro('?intro=anything')).toBe(true);
  });
});
