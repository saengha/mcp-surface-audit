/**
 * Report assembly: collector output -> classified, scored, policy-annotated
 * `SurfaceReport`. This is the only entry point the CLI, the tests and the web
 * page need.
 */

import type {
  Capability,
  PromptCandidate,
  RawSurface,
  ResourceCandidate,
  RiskReason,
  SurfaceReport,
  ToolAssessment,
} from '../core/types.js';
import { assessServer, assessTool } from '../risk/model.js';
import { generatePolicy, diffPolicy } from '../policy/generate.js';
import { scanTargets, type ScanTarget } from '../classifier/injection.js';

export interface BuildOptions {
  generatedAt?: string;
  toolVersion?: string;
}

function resourceCapabilities(resource: ResourceCandidate): Capability[] {
  const caps = new Set<Capability>();
  const uri = resource.uri.toLowerCase();
  if (uri.startsWith('file://') || uri.startsWith('file:')) caps.add('fs.read');
  if (uri.startsWith('http://') || uri.startsWith('https://')) caps.add('net.egress');
  if (/(^|\/)(\.env|\.ssh|id_rsa|credentials)/.test(uri)) caps.add('secrets');
  return [...caps];
}

export function buildReport(
  raw: RawSurface,
  diagnostics: string[] = [],
  options: BuildOptions = {},
): SurfaceReport {
  const generatedAt = options.generatedAt ?? new Date().toISOString();
  const tools = raw.tools.map(assessTool).sort((a, b) => b.score - a.score || a.tool.name.localeCompare(b.tool.name));

  const resources = raw.resources.map((resource) => ({
    ...resource,
    capabilities: resourceCapabilities(resource),
    injections: scanTargets([
      { location: 'description', path: `/resources/${resource.uri}#description`, text: resource.description ?? '' },
      { location: 'name', path: `/resources/${resource.uri}#name`, text: resource.name ?? '' },
    ]),
  }));

  const prompts = raw.prompts.map((prompt) => {
    const targets: ScanTarget[] = [
      { location: 'description', path: `/prompts/${prompt.name}#description`, text: prompt.description ?? '' },
    ];
    prompt.arguments?.forEach((arg, i) => {
      targets.push({
        location: 'schema',
        path: `/prompts/${prompt.name}/arguments/${i}`,
        text: arg.description ?? '',
      });
    });
    return { ...prompt, injections: scanTargets(targets) };
  });

  const nonToolInjections =
    resources.reduce((n, r) => n + r.injections.length, 0) +
    prompts.reduce((n, p) => n + p.injections.length, 0);

  const extraReasons: RiskReason[] = [];
  if (nonToolInjections > 0) {
    extraReasons.push({
      id: 'server.metadata-injection',
      label: `${nonToolInjections} injection finding${nonToolInjections === 1 ? '' : 's'} in resource or prompt metadata`,
      points: Math.min(12, nonToolInjections * 4),
    });
  }

  const assessment = assessServer(tools, nonToolInjections, extraReasons);
  const policy = generatePolicy(raw.server, tools, generatedAt);
  const policyDiff = diffPolicy(policy);

  if (raw.tools.length === 0) diagnostics = [...diagnostics, 'server exposes no tools'];
  if (tools.some((t) => t.findings.length === 0)) {
    const count = tools.filter((t) => t.findings.length === 0).length;
    diagnostics = [...diagnostics, `${count} tool${count === 1 ? '' : 's'} with no capability signal (unclassified)`];
  }

  return {
    schemaVersion: 1,
    generatedAt,
    tool: { name: 'mcp-surface-audit', version: options.toolVersion ?? '0.1.0' },
    server: raw.server,
    tools,
    resources,
    prompts,
    assessment,
    policy,
    policyDiff,
    diagnostics,
  };
}

/** Convenience for callers that only have descriptors already classified. */
export function reclassify(tools: ToolAssessment[]): ToolAssessment[] {
  return tools.map((t) => assessTool(t.tool));
}
