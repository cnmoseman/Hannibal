import { describe, it, expect } from 'vitest';
import { safeHref } from './safeUrl';

describe('safeHref', () => {
  it('passes through http(s) URLs', () => {
    expect(safeHref('https://example.com/x?y=1')).toBe('https://example.com/x?y=1');
    expect(safeHref('http://example.com')).toBe('http://example.com');
    expect(safeHref('HTTPS://EXAMPLE.COM')).toBe('HTTPS://EXAMPLE.COM');
  });

  it('rejects dangerous schemes (returns undefined → no href)', () => {
    expect(safeHref('javascript:alert(1)')).toBeUndefined();
    expect(safeHref("javascript:fetch('/api/settings/llm')")).toBeUndefined();
    expect(safeHref('data:text/html,<script>x</script>')).toBeUndefined();
    expect(safeHref('vbscript:msgbox')).toBeUndefined();
    expect(safeHref('  javascript:alert(1)')).toBeUndefined(); // leading whitespace
  });

  it('rejects empty / nullish', () => {
    expect(safeHref('')).toBeUndefined();
    expect(safeHref(null)).toBeUndefined();
    expect(safeHref(undefined)).toBeUndefined();
  });
});
