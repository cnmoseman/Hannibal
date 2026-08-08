import { describe, it, expect, afterEach } from 'vitest';
import { shouldShowSplash } from './components/Splash';

// shouldShowSplash reads only window.location.search now (the once-per-browser
// localStorage gate was removed — the intro plays every time the vault gate is
// passed). Stub the search string; `?intro=off` is the sole opt-out.
function withIntro(search: string): boolean {
  (globalThis as unknown as { window: unknown }).window = { location: { search } };
  return shouldShowSplash();
}

afterEach(() => {
  delete (globalThis as unknown as { window?: unknown }).window;
});

describe('shouldShowSplash — ?intro= off-switch', () => {
  it('skips the intro only for off-values', () => {
    for (const v of ['off', 'no', '0', 'false', 'none', 'skip']) {
      expect(withIntro(`?intro=${v}`)).toBe(false);
    }
  });

  it('is case-insensitive for off-values', () => {
    expect(withIntro('?intro=OFF')).toBe(false);
    expect(withIntro('?intro=No')).toBe(false);
  });

  it('shows the intro for a real variant or any other value', () => {
    expect(withIntro('?intro=boot')).toBe(true);
    expect(withIntro('?intro=yes')).toBe(true);
    expect(withIntro('?intro=anything')).toBe(true);
  });
});

describe('shouldShowSplash — plays every time the gate is passed', () => {
  it('plays with no ?intro param (no once-per-browser gate)', () => {
    expect(withIntro('')).toBe(true);
  });

  it('plays with unrelated query params present', () => {
    expect(withIntro('?foo=bar')).toBe(true);
  });
});
