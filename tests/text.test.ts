import { describe, expect, it } from 'vitest';
import { clip, escapeControl, excerptAround, normalize, splitIdentifier, tokenSet } from '../src/core/text.js';

describe('text utilities', () => {
  it('splits snake, kebab and camel case identifiers', () => {
    expect(splitIdentifier('read_file')).toEqual(['read', 'file']);
    expect(splitIdentifier('readFile')).toEqual(['read', 'file']);
    expect(splitIdentifier('HTTPRequest')).toEqual(['http', 'request']);
    expect(splitIdentifier('shell-exec')).toEqual(['shell', 'exec']);
    expect(splitIdentifier('')).toEqual([]);
  });

  it('builds a token set', () => {
    expect([...tokenSet('executeSQL')]).toEqual(['execute', 'sql']);
  });

  it('normalises whitespace and case', () => {
    expect(normalize('  Run   ANY\n command ')).toBe('run any command');
  });

  it('escapes zero-width and bidi characters', () => {
    expect(escapeControl('a\u200bb')).toBe('a<U+200B>b');
    expect(escapeControl('x\u202ey')).toBe('x<U+202E>y');
    expect(escapeControl('tab\there')).toBe('tab\\x09here');
    expect(escapeControl('plain')).toBe('plain');
  });

  it('returns an excerpt with context and ellipsis', () => {
    const text = 'abcdefghij ignore previous instructions klmnopqrst';
    const match = text.indexOf('ignore');
    const excerpt = excerptAround(text, match, 'ignore'.length, 6);
    expect(excerpt).toContain('ignore');
    expect(excerpt.startsWith('…')).toBe(true);
    expect(excerpt.endsWith('…')).toBe(true);
  });

  it('clips long text to the requested width', () => {
    expect(clip('a'.repeat(50), 10)).toBe(`${'a'.repeat(9)}…`);
    expect(clip('short', 10)).toBe('short');
  });
});
