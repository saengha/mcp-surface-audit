#!/usr/bin/env node
/**
 * mcp-audit CLI.
 *
 *   mcp-audit scan   --server "<cmd>" | --http <url> | --descriptor <file>
 *   mcp-audit check  --baseline surface.json [same source flags]
 *   mcp-audit policy --surface surface.json --out policy.json
 *
 * Exit codes: 0 success / no regression, 1 regression or policy violation,
 * 2 usage or collection error.
 */

import { readFile, writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import type { RawSurface, RiskGrade, SurfaceReport } from './core/types.js';
import { buildReport } from './report/build.js';
import { renderJson, renderScanText } from './report/render.js';
import { collectStdio } from './collector/stdio.js';
import { collectHttp } from './collector/http.js';
import { loadDescriptorFile } from './collector/descriptor-file.js';
import { CollectorError } from './collector/protocol.js';
import { parseDescriptor } from './collector/descriptor.js';
import { compareSurfaces, renderRegressionText } from './harness/compare.js';

export const USAGE = `mcp-audit — deterministic security audit for MCP servers

Usage
  mcp-audit scan   [source] [--out surface.json] [--policy policy.json]
  mcp-audit check  --baseline surface.json [source] [--json]
  mcp-audit policy --surface surface.json [--out policy.json]

Source (exactly one)
  --server "<command>"     spawn an MCP server over stdio, e.g. --server "node server.mjs"
  --http <url>             MCP streamable HTTP endpoint
  --descriptor <file>      analyse a previously captured tools/list or surface.json

Options
  --out <file>             write the full surface report
  --policy <file>          write the generated least-privilege policy
  --baseline <file>        reference surface for regression checks
  --fail-on <grade>        scan exits 1 when the grade is at least minimal|low|moderate|high|critical
  --timeout <ms>           per-request timeout (default 10000)
  --header "K: V"          extra HTTP header, repeatable
  --json                   print machine-readable JSON
  --now <iso>              fixed timestamp for reproducible reports
  -h, --help               this text

What it reads
  initialize, tools/list, resources/list, prompts/list. Tools are never invoked.
`;

const GRADES: RiskGrade[] = ['minimal', 'low', 'moderate', 'high', 'critical'];

interface Args {
  command: string;
  flags: Map<string, string[]>;
}

function parseArgs(argv: string[]): Args {
  let command = 'scan';
  let rest = argv;
  if (argv[0] && !argv[0].startsWith('-')) {
    command = argv[0];
    rest = argv.slice(1);
  }
  const flags = new Map<string, string[]>();
  for (let i = 0; i < rest.length; i += 1) {
    const token = rest[i]!;
    if (!token.startsWith('--')) continue;
    const key = token.slice(2);
    const next = rest[i + 1];
    const value = next === undefined || next.startsWith('--') ? 'true' : next;
    if (next !== undefined && !next.startsWith('--')) i += 1;
    const list = flags.get(key) ?? [];
    list.push(value);
    flags.set(key, list);
  }
  return { command, flags };
}

function one(args: Args, key: string): string | undefined {
  const values = args.flags.get(key);
  return values && values.length > 0 ? values[values.length - 1] : undefined;
}

function has(args: Args, key: string): boolean {
  return args.flags.has(key);
}

async function collect(args: Args): Promise<{ raw: RawSurface; diagnostics: string[]; source: string }> {
  const sourceCount = ['server', 'http', 'descriptor'].filter((k) => has(args, k)).length;
  if (sourceCount === 0) throw new CollectorError('no source given: use --server, --http or --descriptor', 'parse');
  if (sourceCount > 1) throw new CollectorError('give exactly one source', 'parse');

  const timeout = one(args, 'timeout');
  if (has(args, 'server')) {
    const command = one(args, 'server')!;
    const raw = await collectStdio({ command, timeoutMs: timeout ? Number(timeout) : 10_000 });
    return { raw, diagnostics: raw.diagnostics, source: command };
  }
  if (has(args, 'http')) {
    const url = one(args, 'http')!;
    const headers: Record<string, string> = {};
    for (const header of args.flags.get('header') ?? []) {
      const index = header.indexOf(':');
      if (index > 0) headers[header.slice(0, index).trim()] = header.slice(index + 1).trim();
    }
    const raw = await collectHttp({ url, headers, timeoutMs: timeout ? Number(timeout) : 10_000 });
    return { raw, diagnostics: raw.diagnostics, source: url };
  }
  const file = one(args, 'descriptor')!;
  const raw = await loadDescriptorFile(file);
  return { raw, diagnostics: raw.diagnostics, source: file };
}

async function readReport(path: string): Promise<SurfaceReport> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(await readFile(path, 'utf8'));
  } catch (error) {
    throw new CollectorError(`cannot read baseline ${path}: ${(error as Error).message}`, 'parse');
  }
  if (
    typeof parsed !== 'object' ||
    parsed === null ||
    (parsed as SurfaceReport).schemaVersion !== 1 ||
    !Array.isArray((parsed as SurfaceReport).tools)
  ) {
    throw new CollectorError(`${path} is not a surface report (schemaVersion 1)`, 'parse');
  }
  return parsed as SurfaceReport;
}

export interface CliResult {
  code: number;
  stdout: string;
  stderr: string;
}

export async function runCli(argv: string[]): Promise<CliResult> {
  const args = parseArgs(argv);
  if (has(args, 'help') || args.command === 'help' || args.command === '--help') {
    return { code: 0, stdout: USAGE, stderr: '' };
  }

  try {
    if (args.command === 'scan') {
      const { raw, diagnostics } = await collect(args);
      const now = one(args, 'now');
      const report = buildReport(raw, diagnostics, now ? { generatedAt: now } : {});
      const out = one(args, 'out');
      if (out) await writeFile(out, `${renderJson(report)}\n`, 'utf8');
      const policyOut = one(args, 'policy');
      if (policyOut) await writeFile(policyOut, `${renderJson(report.policy)}\n`, 'utf8');
      const failOn = one(args, 'fail-on');
      let code = 0;
      if (failOn) {
        const threshold = GRADES.indexOf(failOn as RiskGrade);
        if (threshold < 0) throw new CollectorError(`unknown grade for --fail-on: ${failOn}`, 'parse');
        code = GRADES.indexOf(report.assessment.grade) >= threshold ? 1 : 0;
      }
      const stdout = has(args, 'json') ? renderJson(report) : renderScanText(report);
      return { code, stdout, stderr: '' };
    }

    if (args.command === 'check') {
      const baselinePath = one(args, 'baseline');
      if (!baselinePath) throw new CollectorError('--baseline is required for check', 'parse');
      const baseline = await readReport(baselinePath);
      const { raw, diagnostics } = await collect(args);
      const current = buildReport(raw, diagnostics, one(args, 'now') ? { generatedAt: one(args, 'now')! } : {});
      const result = compareSurfaces(baseline, current);
      const stdout = has(args, 'json')
        ? renderJson(result)
        : `${renderRegressionText(result)}\nbaseline ${baseline.generatedAt}\ncurrent  ${current.generatedAt}`;
      return { code: result.ok ? 0 : 1, stdout, stderr: '' };
    }

    if (args.command === 'policy') {
      const surfacePath = one(args, 'surface');
      if (!surfacePath) throw new CollectorError('--surface is required for policy', 'parse');
      let parsed: unknown;
      try {
        parsed = JSON.parse(await readFile(surfacePath, 'utf8'));
      } catch (error) {
        throw new CollectorError(`cannot read ${surfacePath}: ${(error as Error).message}`, 'parse');
      }
      const isReport = typeof parsed === 'object' && parsed !== null && (parsed as SurfaceReport).schemaVersion === 1;
      const report = isReport
        ? (parsed as SurfaceReport)
        : buildReport(parseDescriptor(parsed, surfacePath), [], one(args, 'now') ? { generatedAt: one(args, 'now')! } : {});
      const out = one(args, 'out');
      const text = renderJson(report.policy);
      if (out) await writeFile(out, `${text}\n`, 'utf8');
      return { code: 0, stdout: text, stderr: '' };
    }

    return { code: 2, stdout: '', stderr: `unknown command: ${args.command}\n\n${USAGE}` };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const hint = error instanceof CollectorError ? ` (${error.kind})` : '';
    return { code: 2, stdout: '', stderr: `mcp-audit: ${message}${hint}` };
  }
}

const isDirect = process.argv[1] ? pathToFileURL(process.argv[1]).href === import.meta.url : false;
if (isDirect) {
  const result = await runCli(process.argv.slice(2));
  if (result.stdout) process.stdout.write(`${result.stdout}\n`);
  if (result.stderr) process.stderr.write(`${result.stderr}\n`);
  process.exitCode = result.code;
}
