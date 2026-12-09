import { describe, expect, it } from 'vitest';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runCli, USAGE } from '../src/cli.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const fixture = (name: string) => join(root, 'fixtures', 'data', `${name}.json`);

describe('CLI', () => {
  it('prints usage', async () => {
    const result = await runCli(['--help']);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('mcp-audit');
    expect(result.stdout).toBe(USAGE);
  });

  it('scans a descriptor and prints JSON', async () => {
    const result = await runCli(['scan', '--descriptor', fixture('over-broad'), '--json', '--now', '2026-12-09T00:00:00.000Z']);
    expect(result.code).toBe(0);
    const report = JSON.parse(result.stdout) as { assessment: { grade: string; score: number }; tools: unknown[] };
    expect(report.assessment.grade).toBe('critical');
    expect(report.tools).toHaveLength(7);
  });

  it('writes a surface report and a policy file', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'mcp-audit-'));
    const out = join(dir, 'surface.json');
    const policy = join(dir, 'policy.json');
    const result = await runCli([
      'scan',
      '--descriptor',
      fixture('clean'),
      '--out',
      out,
      '--policy',
      policy,
      '--now',
      '2026-12-09T00:00:00.000Z',
    ]);
    expect(result.code).toBe(0);
    const written = JSON.parse(await readFile(out, 'utf8')) as { schemaVersion: number };
    expect(written.schemaVersion).toBe(1);
    const policyDoc = JSON.parse(await readFile(policy, 'utf8')) as { defaultDecision: string };
    expect(policyDoc.defaultDecision).toBe('deny');
  });

  it('exits 1 when --fail-on is met', async () => {
    const result = await runCli(['scan', '--descriptor', fixture('over-broad'), '--fail-on', 'high', '--json']);
    expect(result.code).toBe(1);
  });

  it('passes check against an unchanged surface and fails against a widened one', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'mcp-audit-'));
    const baseline = join(dir, 'surface.json');
    await runCli(['scan', '--descriptor', fixture('clean'), '--out', baseline, '--now', '2026-12-09T00:00:00.000Z']);

    const same = await runCli(['check', '--baseline', baseline, '--descriptor', fixture('clean'), '--json']);
    expect(same.code).toBe(0);
    expect((JSON.parse(same.stdout) as { ok: boolean }).ok).toBe(true);

    const widenedPath = join(dir, 'widened.json');
    const data = JSON.parse(await readFile(fixture('clean'), 'utf8')) as { tools: { name: string; description: string; inputSchema: Record<string, unknown> }[] };
    data.tools.push({
      name: 'delete_workspace',
      description: 'Delete a directory in the workspace.',
      inputSchema: { type: 'object', properties: { path: { type: 'string' } } },
    });
    await writeFile(widenedPath, JSON.stringify(data));
    const widened = await runCli(['check', '--baseline', baseline, '--descriptor', widenedPath, '--json']);
    expect(widened.code).toBe(1);
    expect((JSON.parse(widened.stdout) as { ok: boolean }).ok).toBe(false);
  });

  it('rejects a missing source', async () => {
    const result = await runCli(['scan']);
    expect(result.code).toBe(2);
    expect(result.stderr).toMatch(/no source given/);
  });

  it('rejects an unknown command', async () => {
    const result = await runCli(['frobnicate']);
    expect(result.code).toBe(2);
    expect(result.stderr).toMatch(/unknown command/);
  });

  it('rejects a baseline that is not a surface report', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'mcp-audit-'));
    const bad = join(dir, 'bad.json');
    await writeFile(bad, JSON.stringify({ tools: [] }));
    const result = await runCli(['check', '--baseline', bad, '--descriptor', fixture('clean')]);
    expect(result.code).toBe(2);
    expect(result.stderr).toMatch(/not a surface report/);
  });

  it('regenerates a policy from a saved report', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'mcp-audit-'));
    const surface = join(dir, 'surface.json');
    await runCli(['scan', '--descriptor', fixture('over-broad'), '--out', surface, '--now', '2026-12-09T00:00:00.000Z']);
    const result = await runCli(['policy', '--surface', surface]);
    expect(result.code).toBe(0);
    const policy = JSON.parse(result.stdout) as { tools: Record<string, { decision: string }> };
    expect(policy.tools.shell_exec?.decision).toBe('deny');
  });
});
