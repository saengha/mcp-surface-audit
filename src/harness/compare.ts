/**
 * CI regression harness.
 *
 * `mcp-audit check --baseline surface.json` compares a previously reviewed
 * surface with the current one and fails when the surface grew:
 *
 *   - a new tool appears (fails when it scores 30 or more)
 *   - an existing tool gains a capability tag
 *   - a schema accepts more than before (new parameter, dropped bound, widened
 *     enum or type, open `additionalProperties`, removed `required`)
 *   - a tool's risk score rises by 10 or more
 *   - a new prompt-injection finding appears
 *   - the generated policy stops denying a tool that used to be denied
 *
 * Removals and narrowed schemas are reported as `info`; they are improvements and
 * must not fail a build.
 */

import type { RegressionFinding, RegressionResult, SurfaceReport } from '../core/types.js';
import { isPlainObject, rootProperties, rootRequired } from '../core/schema.js';

const ADDED_TOOL_FAIL_SCORE = 20;
const RISK_DELTA_FAIL = 10;

const CONSTRAINT_KEYS = ['maxLength', 'maximum', 'exclusiveMaximum', 'maxItems', 'minLength', 'minimum', 'pattern', 'format'] as const;

interface SchemaDelta {
  path: string;
  detail: string;
}

function typeNames(node: unknown): string[] {
  if (!isPlainObject(node)) return [];
  const type = node.type;
  if (Array.isArray(type)) return type.filter((v): v is string => typeof v === 'string');
  if (typeof type === 'string') return [type];
  return [];
}

/** Returns every place where `after` accepts more values than `before`. */
export function schemaWidenings(before: unknown, after: unknown, base = '/inputSchema'): SchemaDelta[] {
  const out: SchemaDelta[] = [];
  if (!isPlainObject(before) || !isPlainObject(after)) {
    if (before !== undefined && !isPlainObject(before) && isPlainObject(after)) {
      out.push({ path: base, detail: 'schema replaced with a broader object schema' });
    }
    return out;
  }

  const beforeProps = rootProperties(before);
  const afterProps = rootProperties(after);
  for (const name of Object.keys(afterProps)) {
    if (!(name in beforeProps)) {
      out.push({ path: `${base}/properties/${name}`, detail: `new parameter "${name}"` });
    }
  }

  const beforeReq = new Set(rootRequired(before));
  for (const name of rootRequired(after)) {
    if (!beforeReq.has(name)) out.push({ path: `${base}/required`, detail: `"${name}" became required` });
  }
  for (const name of beforeReq) {
    if (!rootRequired(after).includes(name)) {
      out.push({ path: `${base}/required`, detail: `"${name}" is no longer required` });
    }
  }

  if (before.additionalProperties === false && after.additionalProperties !== false) {
    out.push({ path: `${base}/additionalProperties`, detail: 'additionalProperties opened' });
  }

  for (const key of CONSTRAINT_KEYS) {
    const had = before[key];
    const hasNow = after[key];
    if (had !== undefined && hasNow === undefined) {
      out.push({ path: `${base}/${key}`, detail: `constraint "${key}" removed` });
    } else if (typeof had === 'number' && typeof hasNow === 'number' && hasNow > had && key.startsWith('max')) {
      out.push({ path: `${base}/${key}`, detail: `${key} raised from ${had} to ${hasNow}` });
    }
  }

  const beforeEnum = before.enum;
  const afterEnum = after.enum;
  if (Array.isArray(beforeEnum) && !Array.isArray(afterEnum)) {
    out.push({ path: `${base}/enum`, detail: 'enum removed' });
  } else if (Array.isArray(beforeEnum) && Array.isArray(afterEnum)) {
    const added = afterEnum.filter((v) => !beforeEnum.includes(v));
    if (added.length > 0) {
      out.push({ path: `${base}/enum`, detail: `enum gained ${added.map(String).join(', ')}` });
    }
  }

  const beforeTypes = typeNames(before);
  const afterTypes = typeNames(after);
  if (beforeTypes.length > 0 && afterTypes.length > 0 && afterTypes.length >= beforeTypes.length) {
    const added = afterTypes.filter((t) => !beforeTypes.includes(t));
    if (added.length > 0) out.push({ path: `${base}/type`, detail: `type widened to include ${added.join(', ')}` });
  }

  // Recurse into declared properties and array items.
  for (const name of Object.keys(afterProps)) {
    if (!(name in beforeProps)) continue;
    out.push(...schemaWidenings(beforeProps[name], afterProps[name], `${base}/properties/${name}`));
  }
  if (before.items !== undefined && after.items !== undefined) {
    out.push(...schemaWidenings(before.items, after.items, `${base}/items`));
  }
  return out;
}

export function compareSurfaces(baseline: SurfaceReport, current: SurfaceReport): RegressionResult {
  const findings: RegressionFinding[] = [];
  const beforeTools = new Map(baseline.tools.map((t) => [t.tool.name, t]));
  const afterTools = new Map(current.tools.map((t) => [t.tool.name, t]));

  let added = 0;
  let removed = 0;
  let capabilityChanges = 0;
  let widenings = 0;
  let riskIncreases = 0;
  let injectionChanges = 0;

  for (const [name, tool] of afterTools) {
    const before = beforeTools.get(name);
    if (!before) {
      added += 1;
      const newCapabilities = tool.capabilities.filter(
        (c) => !baseline.tools.some((b) => b.capabilities.includes(c)),
      );
      const fails = tool.score >= ADDED_TOOL_FAIL_SCORE || newCapabilities.length > 0;
      const severity = fails ? 'fail' : 'warn';
      findings.push({
        id: 'tool.added',
        severity,
        title: `New tool "${name}"`,
        detail:
          `Score ${tool.score} (${tool.grade}); capabilities: ${tool.capabilities.join(', ') || 'none'}. ` +
          (newCapabilities.length > 0
            ? `Introduces ${newCapabilities.join(', ')} to a surface that did not have it. `
            : '') +
          'Review it before merging: a new tool is a new permission.',
        tool: name,
        after: tool.score,
      });
      for (const inj of tool.injections) {
        injectionChanges += 1;
        findings.push({
          id: 'injection.new',
          severity: 'fail',
          title: `New injection finding in new tool "${name}"`,
          detail: `${inj.ruleId} ${inj.title}: ${inj.excerpt}`,
          tool: name,
        });
      }
      continue;
    }

    for (const cap of tool.capabilities) {
      if (before.capabilities.includes(cap)) continue;
      capabilityChanges += 1;
      findings.push({
        id: 'capability.added',
        severity: 'fail',
        title: `"${name}" gained capability ${cap}`,
        detail: `${cap} is now reachable through this tool. Baseline tags: ${before.capabilities.join(', ') || 'none'}.`,
        tool: name,
        before: before.capabilities.join(', '),
        after: tool.capabilities.join(', '),
      });
    }
    for (const cap of before.capabilities) {
      if (tool.capabilities.includes(cap)) continue;
      findings.push({
        id: 'capability.removed',
        severity: 'info',
        title: `"${name}" lost capability ${cap}`,
        detail: 'Surface narrowed.',
        tool: name,
      });
    }

    const deltas = schemaWidenings(before.tool.inputSchema, tool.tool.inputSchema);
    for (const delta of deltas) {
      widenings += 1;
      findings.push({
        id: 'schema.widened',
        severity: 'fail',
        title: `"${name}" schema accepts more input`,
        detail: `${delta.detail} at ${delta.path}`,
        tool: name,
      });
    }

    if (tool.score - before.score >= RISK_DELTA_FAIL) {
      riskIncreases += 1;
      findings.push({
        id: 'risk.increased',
        severity: 'fail',
        title: `"${name}" risk rose from ${before.score} to ${tool.score}`,
        detail: tool.reasons.map((r) => `${r.label} (+${r.points})`).join('; '),
        tool: name,
        before: before.score,
        after: tool.score,
      });
    } else if (tool.score !== before.score) {
      findings.push({
        id: 'risk.changed',
        severity: 'info',
        title: `"${name}" risk ${before.score} -> ${tool.score}`,
        detail: 'Below the regression threshold.',
        tool: name,
        before: before.score,
        after: tool.score,
      });
    }

    const known = new Set(before.injections.map((f) => f.ruleId));
    for (const inj of tool.injections) {
      if (known.has(inj.ruleId)) continue;
      injectionChanges += 1;
      findings.push({
        id: 'injection.new',
        severity: 'fail',
        title: `"${name}" has a new ${inj.severity}-severity injection finding`,
        detail: `${inj.ruleId} ${inj.title}: ${inj.excerpt}`,
        tool: name,
      });
    }

    const beforePolicy = baseline.policy.tools[name];
    const afterPolicy = current.policy.tools[name];
    if (beforePolicy?.decision === 'deny' && afterPolicy?.decision === 'allow') {
      findings.push({
        id: 'policy.relaxed',
        severity: 'fail',
        title: `"${name}" is no longer denied by the generated policy`,
        detail: `Baseline reason: ${beforePolicy.reason}`,
        tool: name,
      });
    }
  }

  for (const name of beforeTools.keys()) {
    if (afterTools.has(name)) continue;
    removed += 1;
    findings.push({
      id: 'tool.removed',
      severity: 'info',
      title: `Tool "${name}" removed`,
      detail: 'Surface narrowed; no action needed.',
      tool: name,
    });
  }

  if (current.server.name !== baseline.server.name) {
    findings.push({
      id: 'server.renamed',
      severity: 'warn',
      title: 'Server identity changed',
      detail: `${baseline.server.name} -> ${current.server.name}`,
    });
  }

  const order: Record<RegressionFinding['severity'], number> = { fail: 0, warn: 1, info: 2 };
  findings.sort((a, b) => order[a.severity] - order[b.severity] || a.id.localeCompare(b.id) || (a.tool ?? '').localeCompare(b.tool ?? ''));

  return {
    ok: !findings.some((f) => f.severity === 'fail'),
    baselineGeneratedAt: baseline.generatedAt,
    currentGeneratedAt: current.generatedAt,
    summary: {
      addedTools: added,
      removedTools: removed,
      capabilityChanges,
      schemaWidenings: widenings,
      riskIncreases,
      injectionChanges,
    },
    findings,
  };
}

export function renderRegressionText(result: RegressionResult): string {
  const lines: string[] = [];
  const s = result.summary;
  lines.push(
    `surface ${result.ok ? 'OK' : 'REGRESSION'} — ` +
      `${s.addedTools} added, ${s.removedTools} removed, ${s.capabilityChanges} capability change(s), ` +
      `${s.schemaWidenings} schema widening(s), ${s.riskIncreases} risk increase(s), ${s.injectionChanges} injection change(s)`,
  );
  for (const f of result.findings) {
    const mark = f.severity === 'fail' ? 'FAIL' : f.severity === 'warn' ? 'WARN' : 'INFO';
    lines.push(`  ${mark.padEnd(4)} ${f.title}`);
    lines.push(`       ${f.detail}`);
  }
  return lines.join('\n');
}
