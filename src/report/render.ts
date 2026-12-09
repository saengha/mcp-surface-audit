/** Plain-text renderers for the CLI. No colour, no tables that break in CI logs. */

import type { SurfaceReport } from '../core/types.js';
import { CAPABILITIES } from '../core/types.js';
import { renderPolicyDiffText } from '../policy/generate.js';

export function renderScanText(report: SurfaceReport): string {
  const lines: string[] = [];
  const s = report.server;
  lines.push(`mcp-surface-audit ${report.tool.version}`);
  lines.push(`server    ${s.name}@${s.version} (${s.transport}, protocol ${s.protocolVersion})`);
  lines.push(`source    ${s.source}`);
  lines.push(`risk      ${report.assessment.score}/100 ${report.assessment.grade.toUpperCase()}`);
  lines.push(
    `surface   ${report.assessment.toolCount} tool(s), ${report.assessment.flaggedToolCount} flagged, ` +
      `${report.assessment.injectionCount} injection finding(s)`,
  );
  const counts = CAPABILITIES.filter((c) => report.assessment.capabilityCounts[c] > 0)
    .map((c) => `${c}:${report.assessment.capabilityCounts[c]}`)
    .join('  ');
  if (counts) lines.push(`caps      ${counts}`);
  lines.push('');

  if (report.tools.length > 0) {
    const width = Math.max(12, ...report.tools.map((t) => t.tool.name.length));
    lines.push(`TOOLS  ${'name'.padEnd(width)}  score  grade     capabilities`);
    for (const t of report.tools) {
      lines.push(
        `       ${t.tool.name.padEnd(width)}  ${String(t.score).padStart(5)}  ${t.grade.padEnd(9)} ${t.capabilities.join(', ') || '-'}`,
      );
    }
    lines.push('');
  }

  const risky = report.tools.filter((t) => t.score >= 20);
  if (risky.length > 0) {
    lines.push('WHY');
    for (const t of risky) {
      lines.push(`  ${t.tool.name} — ${t.score}/100`);
      for (const r of t.reasons) {
        const sign = r.points >= 0 ? '+' : '';
        lines.push(`    ${sign}${r.points}  ${r.label}`);
      }
    }
    lines.push('');
  }

  const injections = report.tools.flatMap((t) =>
    t.injections.map((f) => ({ tool: t.tool.name, ...f })),
  );
  const metadataInjections = [
    ...report.resources.flatMap((r) => r.injections.map((f) => ({ tool: `resource ${r.uri}`, ...f }))),
    ...report.prompts.flatMap((p) => p.injections.map((f) => ({ tool: `prompt ${p.name}`, ...f }))),
  ];
  const all = [...injections, ...metadataInjections];
  if (all.length > 0) {
    lines.push(`INJECTION FINDINGS (${all.length})`);
    for (const f of all) {
      lines.push(`  [${f.severity.toUpperCase()}] ${f.ruleId} ${f.title}`);
      lines.push(`      at ${f.tool} ${f.path}`);
      lines.push(`      ${f.excerpt}`);
    }
    lines.push('');
  }

  const policy = report.policy;
  lines.push(
    `POLICY  default ${policy.defaultDecision}, ${policy.summary.allowed} allowed (${policy.summary.constrained} constrained), ${policy.summary.denied} denied`,
  );
  lines.push('');
  lines.push(renderPolicyDiffText(report.policyDiff));
  lines.push('');

  if (report.diagnostics.length > 0) {
    lines.push('NOTES');
    for (const d of report.diagnostics) lines.push(`  - ${d}`);
    lines.push('');
  }

  lines.push('NEXT');
  lines.push(`  mcp-audit scan --server "${s.source}" --out surface.json`);
  lines.push('  mcp-audit check --baseline surface.json --server "<command>"');
  return lines.join('\n');
}

export function renderJson(value: unknown): string {
  return JSON.stringify(value, null, 2);
}
