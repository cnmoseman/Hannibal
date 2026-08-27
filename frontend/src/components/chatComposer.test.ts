import { describe, it, expect } from 'vitest';
import { contextWindowFor } from './ChatComposer';

describe('contextWindowFor', () => {
  it('knows the local/default models the app ships with', () => {
    // Default local model (OpenAI-compatible / Ollama).
    expect(contextWindowFor('granite4:7b-a1b-h')).toBe(128_000);
    // Gemini (Google) default.
    expect(contextWindowFor('gemini-2.0-flash')).toBe(1_000_000);
    // Grok (xAI) default.
    expect(contextWindowFor('grok-4')).toBe(256_000);
  });

  it('still resolves the hosted models', () => {
    expect(contextWindowFor('claude-sonnet-4-6')).toBe(200_000);
    expect(contextWindowFor('gpt-4o')).toBe(128_000);
    expect(contextWindowFor('meta-llama/llama-3.3-70b-instruct:free')).toBe(128_000);
  });

  it('is case-insensitive', () => {
    expect(contextWindowFor('GEMINI-2.0-FLASH')).toBe(1_000_000);
    expect(contextWindowFor('Grok-4')).toBe(256_000);
  });

  it('returns null for an unknown/empty model so the meter shows tokens without a false denominator', () => {
    // Honest "unknown" beats a confident-wrong 32k that would hide a small model overflowing (review fix).
    expect(contextWindowFor('some-mystery-model')).toBeNull();
    expect(contextWindowFor('')).toBeNull();
  });
});
