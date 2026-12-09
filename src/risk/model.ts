/**
 * Explainable risk scoring.
 *
 * The score is a deterministic function of the capability tags, the schema
 * shape and the injection findings. Every point that reaches the total is
 * recorded as a `RiskReason`, so the report can answer "why is this 72?" without
 * a model and without a log.
 *
 * Two scores exist:
 *   - per tool: what this one tool can do, 0-100
 *   - per server: how bad the whole surface is, 0-100
 *
 * The server score is not an average. A server with one `shell_exec` is worse
 * than a server with forty harmless readers, so the model mixes peak severity
 * with breadth, density and capability chains.
 */

import type {
  Capability,
  CapabilityCounts,
  InjectionFinding,
  InjectionSeverity,
  RiskGrade,
  RiskReason,
  ServerAssessment,
  ToolAssessment,
  ToolCandidate,
} from '../core/types.js';
import { CAPABILITIES, CAPABILITY_LABELS } from '../core/types.js';
import { scanTargets, INJECTION_SEVERITY_POINTS, type ScanTarget } from '../classifier/injection.js';
import { classifyTool } from '../classifier/rules.js';
import { schemaStrings, describeSchema } from '../core/schema.js';
import { clip } from '../core/text.js';

const GRADE_BANDS: { max: number; grade: RiskGrade }[] = [
  { max: 9, grade: 'minimal' },
  { max: 29, grade: 'low' },
  { max: 54, grade: 'moderate' },
  { max: 79, grade: 'high' },
  { max: 100, grade: 'critical' },
];

export function gradeFor(score: number): RiskGrade {
  for (const band of GRADE_BANDS) if (score <= band.max) return band.grade;
  return 'critical';
}

export function clampScore(value: number): number {
  return Math.max(0, Math.min(100, Math.round(value)));
}

const INJECTION_CAP = 34;
const UNBOUNDED_CAP = 6;

/** Questions a reviewer should answer before allowing the tool. */
const REVIEW_QUESTIONS: Partial<Record<Capability, string>> = {
  exec: 'What is the exact command allowlist? A caller-controlled command is remote code execution.',
  'fs.write': 'Which paths may be written, and are secrets and dotfiles excluded?',
  'fs.read': 'Which paths may be read? Unrestricted reads reach credentials and SSH keys.',
  'net.egress': 'Which hosts may be contacted? Unrestricted egress is a data-exfiltration channel.',
  secrets: 'Why does the model need the value rather than a reference? Prefer a secret broker outside the tool.',
  'db.write': 'Is the statement parameterised and scoped to one tenant and one schema?',
  billing: 'What is the per-call and per-day monetary limit, and who approves it?',
};

export interface ToolInjectionScan {
  findings: InjectionFinding[];
  points: number;
  reasons: RiskReason[];
}

export function scanToolMetadata(tool: ToolCandidate): ToolInjectionScan {
  const targets: ScanTarget[] = [
    { location: 'name', path: '/name', text: tool.name },
    { location: 'description', path: '/description', text: tool.description ?? '' },
  ];
  if (tool.title) targets.push({ location: 'title', path: '/title', text: tool.title });
  for (const s of schemaStrings(tool.inputSchema)) {
    targets.push({ location: 'schema', path: s.path, text: s.text });
  }
  if (tool.outputSchema) {
    for (const s of schemaStrings(tool.outputSchema, '/outputSchema')) {
      targets.push({ location: 'schema', path: s.path, text: s.text });
    }
  }
  const findings = scanTargets(targets);
  const bySeverity = (sev: InjectionSeverity) => findings.filter((f) => f.severity === sev).length;
  const raw =
    bySeverity('high') * INJECTION_SEVERITY_POINTS.high +
    bySeverity('medium') * INJECTION_SEVERITY_POINTS.medium +
    bySeverity('low') * INJECTION_SEVERITY_POINTS.low;
  const points = Math.min(INJECTION_CAP, raw);
  const reasons: RiskReason[] = [];
  const scale = raw > INJECTION_CAP ? INJECTION_CAP / raw : 1;
  let assigned = 0;
  for (const sev of ['high', 'medium', 'low'] as const) {
    const count = bySeverity(sev);
    if (count === 0) continue;
    const value = Math.round(count * INJECTION_SEVERITY_POINTS[sev] * scale);
    assigned += value;
    reasons.push({
      id: `injection.${sev}`,
      label:
        `${count} ${sev}-severity prompt-injection finding${count === 1 ? '' : 's'} in metadata` +
        (scale < 1 ? ' (scaled to the 34-point cap)' : ''),
      points: value,
    });
  }
  // Keep the reasons summing exactly to the scored points.
  if (reasons.length > 0 && assigned !== points) {
    const first = reasons[0]!;
    reasons[0] = { ...first, points: first.points + (points - assigned) };
  }
  return { findings, points, reasons };
}

const CHAINS: { pair: [Capability, Capability]; points: number; label: string }[] = [
  {
    pair: ['exec', 'net.egress'],
    points: 8,
    label: 'Command execution plus network egress (download-and-run or reverse shell)',
  },
  {
    pair: ['exec', 'secrets'],
    points: 8,
    label: 'Command execution plus secret access (credential theft)',
  },
  {
    pair: ['exec', 'fs.write'],
    points: 6,
    label: 'Command execution plus filesystem write (persistence)',
  },
  {
    pair: ['secrets', 'net.egress'],
    points: 10,
    label: 'Secret access plus network egress (credential exfiltration)',
  },
  {
    pair: ['fs.write', 'net.egress'],
    points: 5,
    label: 'Filesystem write plus network egress (staging data off-host)',
  },
  {
    pair: ['db.write', 'net.egress'],
    points: 5,
    label: 'Database mutation plus network egress (data export or injection)',
  },
];

export function assessTool(tool: ToolCandidate): ToolAssessment {
  const { ctx, findings, capabilities, weights } = classifyTool(tool);
  const injection = scanToolMetadata(tool);
  const reasons: RiskReason[] = [];

  const primary = weights[0];
  if (primary) {
    reasons.push({
      id: `capability.${primary.capability}`,
      label: `Primary capability: ${CAPABILITY_LABELS[primary.capability].toLowerCase()} (${primary.ruleIds.length} rule${primary.ruleIds.length === 1 ? '' : 's'})`,
      points: primary.weight,
    });
  }
  const rest = weights.slice(1);
  if (rest.length > 0) {
    const secondaryPoints = Math.round(rest.reduce((a, b) => a + b.weight, 0) * 0.45);
    reasons.push({
      id: 'capability.secondary',
      label: `${rest.length} further capability tag${rest.length === 1 ? '' : 's'} (${rest
        .map((r) => r.capability)
        .join(', ')}, weighted at 45%)`,
      points: secondaryPoints,
    });
  }

  let chainPoints = 0;
  for (const chain of CHAINS) {
    if (capabilities.includes(chain.pair[0]) && capabilities.includes(chain.pair[1])) {
      chainPoints += chain.points;
      reasons.push({ id: `chain.${chain.pair[0]}+${chain.pair[1]}`, label: chain.label, points: chain.points });
    }
  }

  let unboundedPoints = 0;
  if (ctx.unbounded.length > 0) {
    unboundedPoints = Math.min(UNBOUNDED_CAP, ctx.unbounded.length * 3);
    reasons.push({
      id: 'schema.unbounded',
      label: `${ctx.unbounded.length} dangerous parameter${ctx.unbounded.length === 1 ? '' : 's'} with no upper bound`,
      points: unboundedPoints,
    });
  }
  let openPoints = 0;
  if (ctx.schemaOpen) {
    openPoints = 4;
    reasons.push({
      id: 'schema.open',
      label: 'Schema accepts undeclared properties or an open union',
      points: openPoints,
    });
  }

  let annotationPoints = 0;
  const annotations = tool.annotations ?? {};
  const writeish = capabilities.some((c) =>
    ['exec', 'fs.write', 'net.egress', 'secrets', 'db.write', 'billing'].includes(c),
  );
  if (annotations.readOnlyHint === true && writeish) {
    annotationPoints += 10;
    reasons.push({
      id: 'annotation.readonly-mismatch',
      label: `Annotation claims read-only while the tool carries ${capabilities.filter((c) => c !== 'fs.read').join(', ')}`,
      points: 10,
    });
  }
  if (annotations.destructiveHint === true) {
    annotationPoints += 4;
    reasons.push({ id: 'annotation.destructive', label: 'Server marks the tool destructive', points: 4 });
  }
  if (annotations.openWorldHint === true && capabilities.includes('net.egress')) {
    annotationPoints += 2;
    reasons.push({ id: 'annotation.open-world', label: 'Server marks the tool open-world', points: 2 });
  }

  reasons.push(...injection.reasons);

  const score = clampScore(
    (primary?.weight ?? 0) +
      Math.round(rest.reduce((a, b) => a + b.weight, 0) * 0.45) +
      chainPoints +
      unboundedPoints +
      openPoints +
      annotationPoints +
      injection.points,
  );

  return {
    tool,
    capabilities,
    findings,
    injections: injection.findings,
    schema: {
      openSchema: ctx.schemaOpen,
      unbounded: ctx.unbounded,
      dangerousParams: ctx.properties
        .filter((p) => ctx.unbounded.some((u) => u.path === p.path))
        .map((p) => p.name),
    },
    score,
    grade: gradeFor(score),
    reasons: reasons.filter((r) => r.points !== 0),
  };
}

export function emptyCapabilityCounts(): CapabilityCounts {
  return CAPABILITIES.reduce((acc, c) => {
    acc[c] = 0;
    return acc;
  }, {} as CapabilityCounts);
}

export function assessServer(tools: ToolAssessment[], extraInjectionCount = 0, extraReasons: RiskReason[] = []): ServerAssessment {
  const capabilityCounts = emptyCapabilityCounts();
  for (const t of tools) for (const c of t.capabilities) capabilityCounts[c] += 1;

  const scores = tools.map((t) => t.score).sort((a, b) => b - a);
  const peak = scores[0] ?? 0;
  const top3 = scores.slice(0, 3);
  const top3Avg = top3.length === 0 ? 0 : top3.reduce((a, b) => a + b, 0) / top3.length;
  const breadth = CAPABILITIES.filter((c) => capabilityCounts[c] > 0).length;
  const flagged = tools.filter((t) => t.score >= 40).length;
  const injectionCount = tools.reduce((a, t) => a + t.injections.length, 0) + extraInjectionCount;

  const reasons: RiskReason[] = [];
  const peakPoints = Math.round(peak * 0.45);
  reasons.push({
    id: 'server.peak',
    label: `Highest single-tool score ${peak}`,
    points: peakPoints,
  });
  const top3Points = Math.round(top3Avg * 0.25);
  reasons.push({
    id: 'server.top3',
    label: `Average of the three riskiest tools ${Math.round(top3Avg)}`,
    points: top3Points,
  });
  const breadthPoints = Math.round(breadth * 2.5);
  if (breadthPoints > 0) {
    reasons.push({
      id: 'server.breadth',
      label: `${breadth} distinct capabilities across the surface`,
      points: breadthPoints,
    });
  }
  const densityPoints = Math.min(12, flagged * 3);
  if (densityPoints > 0) {
    reasons.push({
      id: 'server.density',
      label: `${flagged} tool${flagged === 1 ? '' : 's'} scoring 40 or higher`,
      points: densityPoints,
    });
  }

  const present = new Set(CAPABILITIES.filter((c) => capabilityCounts[c] > 0));
  let chainPoints = 0;
  const serverChains: { a: Capability; b: Capability; points: number; label: string }[] = [
    { a: 'exec', b: 'net.egress', points: 8, label: 'Surface combines command execution with network egress' },
    { a: 'secrets', b: 'net.egress', points: 8, label: 'Surface combines secret access with network egress' },
    { a: 'exec', b: 'fs.write', points: 6, label: 'Surface combines command execution with filesystem write' },
    { a: 'db.write', b: 'net.egress', points: 5, label: 'Surface combines database mutation with network egress' },
    { a: 'billing', b: 'net.egress', points: 4, label: 'Surface combines billing with network egress' },
  ];
  for (const chain of serverChains) {
    if (!present.has(chain.a) || !present.has(chain.b)) continue;
    // Same-chain tools already pay the per-tool bonus; the server bonus only
    // applies when the chain spans more than one tool.
    const inOneTool = tools.some(
      (t) => t.capabilities.includes(chain.a) && t.capabilities.includes(chain.b),
    );
    if (inOneTool) continue;
    chainPoints += chain.points;
    reasons.push({ id: `server.chain.${chain.a}+${chain.b}`, label: chain.label, points: chain.points });
  }

  reasons.push(...extraReasons);

  const score = clampScore(peakPoints + top3Points + breadthPoints + densityPoints + chainPoints);
  return {
    score,
    grade: gradeFor(score),
    reasons: reasons.filter((r) => r.points !== 0),
    capabilityCounts,
    toolCount: tools.length,
    flaggedToolCount: flagged,
    injectionCount,
  };
}

/** Short, human sentence used in tables and the web report. */
export function primaryReason(assessment: ToolAssessment): string {
  const top = [...assessment.reasons].sort((a, b) => Math.abs(b.points) - Math.abs(a.points))[0];
  return top ? top.label : 'No risky capability detected';
}

export function toolQuestion(assessment: ToolAssessment): string | undefined {
  const cap = assessment.capabilities.find((c) => REVIEW_QUESTIONS[c]);
  return cap ? REVIEW_QUESTIONS[cap] : undefined;
}

export function schemaSummary(tool: ToolCandidate): string {
  return describeSchema(tool.inputSchema);
}

export function describeEvidence(finding: ToolAssessment['findings'][number]): string {
  const e = finding.evidence[0];
  if (!e) return finding.title;
  return `${clip(e.matched, 60)} at ${e.path}`;
}
