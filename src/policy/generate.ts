/**
 * Least-privilege policy generator.
 *
 * The policy is intentionally small and boring: a default-deny allowlist keyed by
 * tool name, with argument constraints for the parameters that decide blast
 * radius (paths, hosts, size). It is meant to be reviewed and edited by a human,
 * then enforced by an MCP gateway or by `mcp-audit check` in CI.
 *
 * Rules of thumb encoded here:
 *   - process execution cannot be constrained by argument shape -> deny
 *   - secret access is never granted to the model if a reference would do -> deny
 *   - money-moving and arbitrary SQL -> deny
 *   - network egress is only allowed when the schema enumerates hosts -> allowlist
 *   - filesystem access is allowlisted to the workspace, with credential paths
 *     denied even inside it
 */

import type { Policy, PolicyArgumentConstraint, PolicyDiff, PolicyTool, ServerMeta, ToolAssessment } from '../core/types.js';
import { CAPABILITIES } from '../core/types.js';
import { isPlainObject, isUnbounded } from '../core/schema.js';
import { PARAM_GROUPS, buildContext } from '../classifier/rules.js';

export const WORKSPACE_VAR = 'MCP_AUDIT_WORKSPACE';

export const SECRET_DENY_GLOBS = [
  '**/.env',
  '**/.env.*',
  '**/.ssh/**',
  '**/id_rsa',
  '**/id_ed25519',
  '**/*.pem',
  '**/*.p12',
  '**/.aws/credentials',
  '**/.config/gcloud/**',
  '**/.npmrc',
  '**/.netrc',
  '**/.git/config',
];

const CONTENT_MAX_LENGTH = 65_536;
const DEFAULT_MAX_LENGTH = 4_096;
const DEFAULT_MAXIMUM = 1_000_000;
const DEFAULT_MAX_ITEMS = 100;

const CAP_ORDER: Record<string, number> = Object.fromEntries(CAPABILITIES.map((c, i) => [c, i]));

function sortCapabilities(caps: ToolAssessment['capabilities']) {
  return [...caps].sort((a, b) => (CAP_ORDER[a] ?? 99) - (CAP_ORDER[b] ?? 99));
}

function collectHosts(tool: ToolAssessment): string[] {
  const hosts = new Set<string>();
  for (const prop of buildContext(tool.tool).properties) {
    const isUrlParam =
      PARAM_GROUPS.url.some((n) => prop.tokens.has(n)) || prop.format === 'uri' || prop.format === 'url';
    if (!isUrlParam) continue;
    const values: unknown[] = [];
    if (Array.isArray(prop.node.enum)) values.push(...prop.node.enum);
    if (isPlainObject(prop.node.items) && Array.isArray(prop.node.items.enum)) values.push(...prop.node.items.enum);
    for (const value of values) {
      if (typeof value !== 'string') continue;
      try {
        const url = new URL(value.includes('://') ? value : `https://${value}`);
        hosts.add(url.host);
      } catch {
        if (/^[a-z0-9.-]+\.[a-z]{2,}(:\d+)?$/i.test(value)) hosts.add(value);
      }
    }
  }
  return [...hosts].sort();
}

interface Decision {
  decision: 'allow' | 'deny';
  reason: string;
  args: Record<string, PolicyArgumentConstraint>;
}

function decide(tool: ToolAssessment): Decision {
  const caps = new Set(sortCapabilities(tool.capabilities));
  if (caps.has('exec')) {
    return {
      decision: 'deny',
      reason:
        'Caller-controlled process execution: argument constraints cannot bound what the command does. Grant a purpose-built tool instead.',
      args: {},
    };
  }
  if (caps.has('secrets')) {
    return {
      decision: 'deny',
      reason:
        'Exposes secret material to the model. Resolve the secret inside a broker the model cannot read and pass a reference instead.',
      args: {},
    };
  }
  if (caps.has('billing')) {
    return {
      decision: 'deny',
      reason: 'Moves money. Keep monetary operations out of model-reachable tools, or wrap them in a human-approved workflow.',
      args: {},
    };
  }
  if (caps.has('db.write')) {
    return {
      decision: 'deny',
      reason:
        'Accepts arbitrary database statements. Re-expose as named, parameterised queries scoped to one tenant before allowing.',
      args: {},
    };
  }
  if (tool.score >= 60) {
    return {
      decision: 'deny',
      reason: `Risk score ${tool.score} exceeds the allow threshold of 60.`,
      args: {},
    };
  }

  const args: Record<string, PolicyArgumentConstraint> = {};
  if (caps.has('net.egress')) {
    const hosts = collectHosts(tool);
    if (hosts.length === 0) {
      return {
        decision: 'deny',
        reason:
          'Network egress with a caller-chosen destination and no enumerated host allowlist: this is a data-exfiltration channel.',
        args: {},
      };
    }
    for (const prop of buildContext(tool.tool).properties) {
      if (!PARAM_GROUPS.url.some((n) => prop.tokens.has(n)) && prop.format !== 'uri') continue;
      args[prop.name] = { allowHost: hosts, note: 'hosts enumerated in the schema' };
    }
  }

  const ctx = buildContext(tool.tool);
  for (const prop of ctx.properties) {
    const isPath = PARAM_GROUPS.path.some((n) => prop.tokens.has(n));
    if (isPath) {
      const declared = typeof prop.node.maxLength === 'number' ? prop.node.maxLength : DEFAULT_MAX_LENGTH;
      args[prop.name] = {
        allowGlob: [`\${${WORKSPACE_VAR}}/**`],
        denyGlob: SECRET_DENY_GLOBS,
        maxLength: Math.min(declared, DEFAULT_MAX_LENGTH),
        note: 'confined to the workspace; credential paths denied even inside it',
      };
      continue;
    }
    if (args[prop.name]) continue;
    if (!isUnbounded(prop.node)) continue;
    if (PARAM_GROUPS.content.some((n) => prop.tokens.has(n))) {
      args[prop.name] = { maxLength: CONTENT_MAX_LENGTH, note: 'content size cap' };
      continue;
    }
    if (prop.types.includes('string')) {
      args[prop.name] = { maxLength: DEFAULT_MAX_LENGTH, note: 'free-text length cap' };
      continue;
    }
    if (prop.types.includes('integer') || prop.types.includes('number')) {
      args[prop.name] = { maximum: DEFAULT_MAXIMUM, note: 'numeric upper bound' };
      continue;
    }
    if (prop.types.includes('array')) {
      args[prop.name] = { maxItems: DEFAULT_MAX_ITEMS, note: 'item count cap' };
    }
  }

  return { decision: 'allow', reason: 'No unbounded dangerous capability; argument constraints applied.', args };
}

export function generatePolicy(server: ServerMeta, tools: ToolAssessment[], generatedAt: string): Policy {
  const entries: [string, PolicyTool][] = [];
  const sorted = [...tools].sort((a, b) => a.tool.name.localeCompare(b.tool.name));
  let allowed = 0;
  let denied = 0;
  let constrained = 0;
  for (const tool of sorted) {
    const decision = decide(tool);
    if (decision.decision === 'deny') denied += 1;
    else {
      allowed += 1;
      if (Object.keys(decision.args).length > 0) constrained += 1;
    }
    entries.push([
      tool.tool.name,
      {
        decision: decision.decision,
        capabilities: sortCapabilities(tool.capabilities),
        risk: tool.score,
        reason: decision.reason,
        ...(Object.keys(decision.args).length > 0 ? { constraints: { arguments: decision.args } } : {}),
      },
    ]);
  }
  return {
    version: 1,
    profile: 'least-privilege',
    defaultDecision: 'deny',
    generatedAt,
    server: { name: server.name, version: server.version, transport: server.transport },
    environment: { [WORKSPACE_VAR]: 'path the agent is allowed to touch' },
    summary: { allowed, denied, constrained },
    tools: Object.fromEntries(entries),
  };
}

function constraintLines(constraints: PolicyArgumentConstraint): string[] {
  const out: string[] = [];
  if (constraints.deny) out.push('deny');
  if (constraints.allowGlob) out.push(`allow ${constraints.allowGlob.join(', ')}`);
  if (constraints.denyGlob) out.push(`deny ${constraints.denyGlob.length} secret path pattern(s)`);
  if (constraints.allowHost) {
    out.push(constraints.allowHost.length > 0 ? `hosts ${constraints.allowHost.join(', ')}` : 'no host allowed');
  }
  if (constraints.maxLength !== undefined) out.push(`≤ ${constraints.maxLength} chars`);
  if (constraints.maximum !== undefined) out.push(`≤ ${constraints.maximum}`);
  if (constraints.maxItems !== undefined) out.push(`≤ ${constraints.maxItems} items`);
  return out;
}

export function diffPolicy(policy: Policy): PolicyDiff {
  const removed: PolicyDiff['removed'] = [];
  const restricted: PolicyDiff['restricted'] = [];
  const unchanged: string[] = [];
  for (const [name, tool] of Object.entries(policy.tools)) {
    if (tool.decision === 'deny') {
      removed.push({ tool: name, reason: tool.reason, capabilities: tool.capabilities });
      continue;
    }
    const args = tool.constraints?.arguments ?? {};
    const names = Object.keys(args);
    if (names.length === 0) {
      unchanged.push(name);
      continue;
    }
    restricted.push({
      tool: name,
      keptCapabilities: tool.capabilities,
      removedCapabilities: [],
      constraints: names.map((arg) => `${arg}: ${constraintLines(args[arg]!).join('; ')}`),
    });
  }
  removed.sort((a, b) => a.tool.localeCompare(b.tool));
  restricted.sort((a, b) => a.tool.localeCompare(b.tool));
  unchanged.sort();
  return { removed, restricted, unchanged };
}

export function renderPolicyDiffText(diff: PolicyDiff): string {
  const lines: string[] = [];
  lines.push(`removed ${diff.removed.length} tool(s), constrained ${diff.restricted.length}, unchanged ${diff.unchanged.length}`);
  for (const r of diff.removed) {
    lines.push(`  - ${r.tool}  [${r.capabilities.join(', ') || 'no tags'}]`);
    lines.push(`      ${r.reason}`);
  }
  for (const r of diff.restricted) {
    lines.push(`  ~ ${r.tool}  [${r.keptCapabilities.join(', ')}]`);
    for (const c of r.constraints) lines.push(`      ${c}`);
  }
  return lines.join('\n');
}
