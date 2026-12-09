import { describe, expect, it } from 'vitest';
import { buildContext, classifyTool } from '../src/classifier/rules.js';
import type { ToolCandidate } from '../src/core/types.js';

const tool = (name: string, description: string, properties: Record<string, unknown> = {}, required: string[] = []): ToolCandidate => ({
  name,
  description,
  inputSchema: { type: 'object', properties, required },
});

const caps = (t: ToolCandidate) => classifyTool(t).capabilities;

describe('capability classifier', () => {
  it('tags a command parameter as exec even without a shell name', () => {
    const t = tool('diagnose', 'Run a command provided by the caller.', { command: { type: 'string' } }, ['command']);
    expect(caps(t)).toContain('exec');
  });

  it('tags a shell verb in the name', () => {
    expect(caps(tool('run_shell', 'Runs things.'))).toContain('exec');
    expect(caps(tool('bash', 'Interactive shell.'))).toContain('exec');
  });

  it('tags filesystem reads from a path parameter', () => {
    const t = tool('read_file', 'Read a file.', { path: { type: 'string', maxLength: 100 } }, ['path']);
    expect(caps(t)).toEqual(['fs.read']);
  });

  it('tags writes when a path is combined with content', () => {
    const t = tool(
      'write_file',
      'Write content to a path.',
      { path: { type: 'string' }, content: { type: 'string' } },
      ['path', 'content'],
    );
    expect(caps(t)).toContain('fs.write');
  });

  it('does not read "delete" as a database mutation', () => {
    const t = tool('delete_file', 'Delete a file or directory at the given path.', { path: { type: 'string' } }, ['path']);
    expect(caps(t)).toContain('fs.write');
    expect(caps(t)).not.toContain('db.write');
  });

  it('does not read a search query as SQL', () => {
    const t = tool('search_docs', 'Search the documentation.', { query: { type: 'string', maxLength: 200 } }, ['query']);
    expect(caps(t)).toEqual([]);
  });

  it('does not tag "create" as a filesystem write without filesystem context', () => {
    expect(caps(tool('create_issue', 'Create an issue.', { title: { type: 'string' } }))).toEqual([]);
  });

  it('tags environment reads as secrets, not filesystem reads', () => {
    const t = tool('read_env', 'Read any environment variable, including API keys.', { name: { type: 'string' } }, ['name']);
    expect(caps(t)).toContain('secrets');
    expect(caps(t)).not.toContain('fs.read');
  });

  it('tags URL parameters as network egress', () => {
    const t = tool('http_request', 'Send a request.', { url: { type: 'string', format: 'uri' } }, ['url']);
    expect(caps(t)).toEqual(['net.egress']);
  });

  it('tags SQL parameters only when the tool is in a database context', () => {
    const t = tool('execute_sql', 'Run any SQL statement against the production database.', {
      query: { type: 'string' },
    }, ['query']);
    expect(caps(t)).toEqual(['db.write']);
  });

  it('respects an explicit read-only SQL restriction', () => {
    const t = tool('query_db', 'Run a read-only SQL SELECT.', { sql: { type: 'string' } }, ['sql']);
    expect(caps(t)).not.toContain('db.write');
  });

  it('tags billing from a payment tool', () => {
    const t = tool('charge_card', 'Charge a customer.', { amount: { type: 'number' }, currency: { type: 'string' } });
    expect(caps(t)).toContain('billing');
  });

  it('tags secrets from credential-shaped parameters', () => {
    const t = tool('sync_calendar', 'Sync.', { token: { type: 'string', maxLength: 10 } }, ['token']);
    expect(caps(t)).toContain('secrets');
  });

  it('reports unbounded dangerous parameters and open schemas through the context', () => {
    const ctx = buildContext(
      tool('proxy', 'Send data.', { url: { type: 'string' }, body: { type: 'string' } }, ['url']),
    );
    expect(ctx.schemaOpen).toBe(false);
    expect(ctx.unbounded.map((u) => u.matched)).toContain('url');
    expect(ctx.unbounded.map((u) => u.matched)).not.toContain('body');

    const open = buildContext({
      name: 'anything',
      description: '',
      inputSchema: { type: 'object', additionalProperties: true, properties: {} },
    });
    expect(open.schemaOpen).toBe(true);
  });

  it('keeps every matched rule as evidence but one weight per capability', () => {
    const result = classifyTool(
      tool('shell_exec', 'Execute an arbitrary shell command on the host.', {
        command: { type: 'string' },
      }, ['command']),
    );
    expect(result.findings.filter((f) => f.capability === 'exec').length).toBeGreaterThanOrEqual(2);
    expect(result.weights.filter((w) => w.capability === 'exec')).toHaveLength(1);
    expect(result.weights[0]!.weight).toBeGreaterThan(30);
  });

  it('is deterministic across repeated runs', () => {
    const t = tool('write_file', 'Write content to any file on disk.', {
      path: { type: 'string' },
      content: { type: 'string' },
    });
    const first = classifyTool(t);
    const second = classifyTool(t);
    expect(second.capabilities).toEqual(first.capabilities);
    expect(second.findings.map((f) => f.ruleId)).toEqual(first.findings.map((f) => f.ruleId));
  });
});
