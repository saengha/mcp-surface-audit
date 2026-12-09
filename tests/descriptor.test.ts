import { describe, expect, it } from 'vitest';
import { parseDescriptor } from '../src/collector/descriptor.js';
import { CollectorError } from '../src/collector/protocol.js';
import { buildReport } from '../src/report/build.js';

const single = {
  name: 'read_file',
  description: 'Read a file from disk.',
  inputSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] },
};

describe('descriptor loader', () => {
  it('reads a tools/list result', () => {
    const surface = parseDescriptor({ tools: [single] });
    expect(surface.tools).toHaveLength(1);
    expect(surface.tools[0]?.name).toBe('read_file');
    expect(surface.server.transport).toBe('descriptor');
  });

  it('reads a JSON-RPC envelope around tools/list', () => {
    const surface = parseDescriptor({ jsonrpc: '2.0', id: 1, result: { tools: [single] } });
    expect(surface.tools[0]?.name).toBe('read_file');
  });

  it('reads a bare array of tools', () => {
    const surface = parseDescriptor([single, { ...single, name: 'write_file' }]);
    expect(surface.tools.map((t) => t.name)).toEqual(['read_file', 'write_file']);
  });

  it('reads a single tool descriptor', () => {
    expect(parseDescriptor(single).tools).toHaveLength(1);
  });

  it('restores descriptors from a saved surface report', () => {
    const report = buildReport(
      {
        server: { name: 'saved', version: '1', protocolVersion: '2025-06-18', transport: 'stdio', source: 'x' },
        tools: [single],
        resources: [],
        prompts: [],
      },
      [],
      { generatedAt: '2026-12-09T00:00:00.000Z' },
    );
    const surface = parseDescriptor(JSON.stringify(report));
    expect(surface.server.name).toBe('saved');
    expect(surface.tools[0]?.inputSchema).toEqual(single.inputSchema);
  });

  it('accepts a JSON string and reports where it came from', () => {
    const surface = parseDescriptor(JSON.stringify({ tools: [single] }), 'clipboard');
    expect(surface.server.source).toBe('clipboard');
  });

  it('throws on invalid JSON', () => {
    expect(() => parseDescriptor('{oops')).toThrow(CollectorError);
    expect(() => parseDescriptor('{oops')).toThrow(/JSON parse error/);
  });

  it('throws when no tools array exists', () => {
    expect(() => parseDescriptor({ hello: 'world' })).toThrow(/could not find a tools array/);
    expect(() => parseDescriptor('null')).toThrow(CollectorError);
  });

  it('keeps server metadata when present', () => {
    const surface = parseDescriptor({
      server: { name: 'custom', version: '9.9.9', protocolVersion: '2024-11-05', instructions: 'Careful.' },
      tools: [single],
    });
    expect(surface.server.name).toBe('custom');
    expect(surface.server.protocolVersion).toBe('2024-11-05');
    expect(surface.server.instructions).toBe('Careful.');
  });
});
