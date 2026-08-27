import { describe, it, expect } from 'vitest';
import { parseWireFrame } from './wireEvent';

type Ev = { type: string; status?: string };

describe('parseWireFrame', () => {
  it('parses a valid frame into a typed object', () => {
    expect(parseWireFrame<Ev>('{"type":"auto_done","status":"done"}')).toEqual({
      type: 'auto_done',
      status: 'done',
    });
  });

  it('returns null for a malformed frame without throwing', () => {
    expect(() => parseWireFrame<Ev>('{not json')).not.toThrow();
    expect(parseWireFrame<Ev>('{not json')).toBeNull();
    expect(parseWireFrame<Ev>('')).toBeNull();
  });

  it('returns null when the frame is valid JSON but not an event object', () => {
    expect(parseWireFrame<Ev>('42')).toBeNull();
    expect(parseWireFrame<Ev>('"a string"')).toBeNull();
    expect(parseWireFrame<Ev>('null')).toBeNull();
    expect(parseWireFrame<Ev>('[1,2,3]')).toBeNull();      // array has no string `type`
    expect(parseWireFrame<Ev>('{"kind":"executed"}')).toBeNull(); // missing `type`
    expect(parseWireFrame<Ev>('{"type":1}')).toBeNull();   // `type` not a string
  });

  it('returns null for non-string input', () => {
    expect(parseWireFrame<Ev>(undefined)).toBeNull();
    expect(parseWireFrame<Ev>(null)).toBeNull();
    expect(parseWireFrame<Ev>({ type: 'x' })).toBeNull();
  });
});
