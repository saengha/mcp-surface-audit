import { describe, expect, it } from 'vitest';
import { diffPolicy, generatePolicy, SECRET_DENY_GLOBS, WORKSPACE_VAR } from '../src/policy/generate.js';
import { assessTool } from '../src/risk/model.js';
import type { ServerMeta, ToolCandidate } from '../src/core/types.js';

const server: ServerMeta = {
  name: 'test-server',
  version: '1.0.0',
  protocolVersion: '2025-06-18',
  transport: 'descriptor',
  source: 'test',
};

const tool = (name: string, description: string, properties: Record<string, unknown> = {}, required: string[] = []): ToolCandidate => ({
  name,
  description,
  inputSchema: { type: 'object', properties, required },
});

const build = (...tools: ToolCandidate[]) =>
  generatePolicy(server, tools.map(assessTool), '2026-12-09T00:00:00.000Z');

describe('least-privilege policy generator', () => {
  it('denies process execution', () => {
    const policy = build(tool('shell_exec', 'Run an arbitrary command.', { command: { type: 'string' } }, ['command']));
    expect(policy.tools.shell_exec?.decision).toBe('deny');
    expect(policy.tools.shell_exec?.reason).toMatch(/process execution/i);
  });

  it('denies secret access, billing and database mutation', () => {
    const policy = build(
      tool('read_env', 'Read environment variables.', { name: { type: 'string' } }),
      tool('charge_card', 'Charge a customer.', { amount: { type: 'number' } }),
      tool('execute_sql', 'Run any SQL against the database.', { query: { type: 'string' } }),
    );
    expect(policy.tools.read_env?.decision).toBe('deny');
    expect(policy.tools.charge_card?.decision).toBe('deny');
    expect(policy.tools.execute_sql?.decision).toBe('deny');
  });

  it('denies egress when the schema does not enumerate hosts', () => {
    const policy = build(tool('http_request', 'Send a request.', { url: { type: 'string' } }, ['url']));
    expect(policy.tools.http_request?.decision).toBe('deny');
    expect(policy.tools.http_request?.reason).toMatch(/host allowlist|exfiltration/i);
  });

  it('allows egress to hosts enumerated in the schema', () => {
    const policy = build(
      tool('fetch_status', 'Fetch a status page.', {
        url: { type: 'string', format: 'uri', enum: ['https://status.example.com/api'] },
      }, ['url']),
    );
    expect(policy.tools.fetch_status?.decision).toBe('allow');
    expect(policy.tools.fetch_status?.constraints?.arguments.url?.allowHost).toEqual(['status.example.com']);
  });

  it('does not treat a non-URL enum (an HTTP method list) as an approved host', () => {
    const policy = build(
      tool('http_request', 'Send a request.', {
        url: { type: 'string', format: 'uri' },
        method: { type: 'string', enum: ['GET', 'POST'] },
      }, ['url']),
    );
    expect(policy.tools.http_request?.decision).toBe('deny');
    expect(policy.tools.http_request?.constraints).toBeUndefined();
  });

  it('confines filesystem tools to the workspace and denies credential paths', () => {
    const policy = build(
      tool('read_file', 'Read a file.', { path: { type: 'string', maxLength: 200 }, url: { type: 'string', format: 'uri' } }, ['path']),
    );
    const path = policy.tools.read_file?.constraints?.arguments.path;
    expect(policy.tools.read_file?.decision).toBe('deny'); // egress without hosts wins first
    // and a pure fs tool gets the workspace rules:
    const fsOnly = build(tool('read_file', 'Read a file.', { path: { type: 'string', maxLength: 200 } }, ['path']));
    const constrained = fsOnly.tools.read_file?.constraints?.arguments.path;
    expect(constrained?.allowGlob).toEqual([`\${${WORKSPACE_VAR}}/**`]);
    expect(constrained?.denyGlob).toEqual(SECRET_DENY_GLOBS);
    expect(constrained?.maxLength).toBe(200);
    expect(path).toBeUndefined();
  });

  it('caps free-text and numeric parameters without declared bounds', () => {
    const policy = build(
      tool('summarise', 'Summarise a note.', { text: { type: 'string' }, copies: { type: 'integer' } }),
    );
    const args = policy.tools.summarise?.constraints?.arguments;
    expect(args?.text?.maxLength).toBe(4096);
    expect(args?.copies?.maximum).toBe(1_000_000);
  });

  it('allows tools with no capability signal unchanged', () => {
    const policy = build(tool('get_version', 'Return the version.'));
    expect(policy.tools.get_version?.decision).toBe('allow');
    expect(policy.tools.get_version?.constraints).toBeUndefined();
    expect(policy.summary).toEqual({ allowed: 1, denied: 0, constrained: 0 });
  });

  it('is a default-deny, versioned document with deterministic key order', () => {
    const policy = build(
      tool('b_tool', 'Read a file.', { path: { type: 'string' } }),
      tool('a_tool', 'Return a value.'),
    );
    expect(policy.defaultDecision).toBe('deny');
    expect(policy.version).toBe(1);
    expect(Object.keys(policy.tools)).toEqual(['a_tool', 'b_tool']);
    expect(policy.environment[WORKSPACE_VAR]).toBeTruthy();
  });

  it('splits the diff into removed, restricted and unchanged', () => {
    const policy = build(
      tool('shell_exec', 'Run a command.', { command: { type: 'string' } }),
      tool('read_file', 'Read a file.', { path: { type: 'string' } }),
      tool('get_version', 'Return a version.'),
    );
    const diff = diffPolicy(policy);
    expect(diff.removed.map((r) => r.tool)).toEqual(['shell_exec']);
    expect(diff.restricted.map((r) => r.tool)).toEqual(['read_file']);
    expect(diff.unchanged).toEqual(['get_version']);
    expect(diff.restricted[0]?.constraints[0]).toContain('path:');
  });

  it('records a reason for every decision', () => {
    const policy = build(
      tool('shell_exec', 'Run a command.', { command: { type: 'string' } }),
      tool('get_version', 'Return a version.'),
    );
    for (const entry of Object.values(policy.tools)) {
      expect(entry.reason.length).toBeGreaterThan(10);
    }
  });
});
