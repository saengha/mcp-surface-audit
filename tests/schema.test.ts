import { describe, expect, it } from 'vitest';
import {
  describeSchema,
  isOpenSchema,
  isUnbounded,
  paramShapes,
  rootProperties,
  rootRequired,
  schemaStrings,
  walkSchema,
} from '../src/core/schema.js';

describe('schema helpers', () => {
  const schema = {
    type: 'object',
    properties: {
      path: { type: 'string', description: 'File path.' },
      options: {
        type: 'object',
        properties: { dry_run: { type: 'boolean', title: 'Dry run' } },
      },
      tags: { type: 'array', items: { type: 'string', enum: ['a', 'b'] } },
    },
    required: ['path'],
  };

  it('walks nested properties with JSON-pointer paths', () => {
    const nodes = walkSchema(schema);
    const paths = nodes.map((n) => n.path);
    expect(paths).toContain('/inputSchema/properties/path');
    expect(paths).toContain('/inputSchema/properties/options/properties/dry_run');
    expect(paths).toContain('/inputSchema/properties/tags/items');
  });

  it('reads root properties and required fields', () => {
    expect(Object.keys(rootProperties(schema))).toEqual(['path', 'options', 'tags']);
    expect(rootRequired(schema)).toEqual(['path']);
    expect(rootProperties(undefined)).toEqual({});
    expect(rootRequired({ required: 'nope' })).toEqual([]);
  });

  it('collects descriptions, titles and enum values', () => {
    const texts = schemaStrings(schema).map((s) => s.text);
    expect(texts).toContain('File path.');
    expect(texts).toContain('Dry run');
    expect(texts).toContain('a');
    expect(texts).toContain('b');
  });

  it('detects unbounded strings, numbers and arrays', () => {
    expect(isUnbounded({ type: 'string' })).toBe(true);
    expect(isUnbounded({ type: 'string', maxLength: 10 })).toBe(false);
    expect(isUnbounded({ type: 'string', enum: ['x'] })).toBe(false);
    expect(isUnbounded({ type: 'string', pattern: '^a$' })).toBe(false);
    expect(isUnbounded({ type: 'integer' })).toBe(true);
    expect(isUnbounded({ type: 'integer', maximum: 5 })).toBe(false);
    expect(isUnbounded({ type: 'array' })).toBe(true);
    expect(isUnbounded({ type: 'array', maxItems: 2 })).toBe(false);
    expect(isUnbounded({ type: 'boolean' })).toBe(false);
  });

  it('flags open object schemas', () => {
    expect(isOpenSchema({ type: 'object', additionalProperties: true })).toBe(true);
    expect(isOpenSchema({ type: 'object', properties: { a: {} } })).toBe(false);
    expect(isOpenSchema({ type: 'object', properties: {} })).toBe(true);
    expect(isOpenSchema(undefined)).toBe(false);
  });

  it('summarises parameters and required markers', () => {
    expect(describeSchema(schema)).toBe('path, options?, tags?');
    expect(describeSchema({ type: 'object', properties: {} })).toBe('no parameters');
    const shapes = paramShapes(schema);
    expect(shapes.map((s) => s.name)).toEqual(['path', 'options', 'tags']);
    expect(shapes[2]?.isArray).toBe(true);
    expect(shapes[0]?.bounded).toBe(false);
  });
});
