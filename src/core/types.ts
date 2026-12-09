/**
 * Shared data model for MCP Surface Auditor.
 *
 * Everything in this file is serialisable: a report written by the CLI can be
 * read back by the web page and by `mcp-audit check` without any server access.
 */

export const CAPABILITIES = [
  'exec',
  'fs.read',
  'fs.write',
  'net.egress',
  'secrets',
  'db.write',
  'billing',
] as const;

export type Capability = (typeof CAPABILITIES)[number];

export const CAPABILITY_LABELS: Record<Capability, string> = {
  exec: 'Process execution',
  'fs.read': 'Filesystem read',
  'fs.write': 'Filesystem write',
  'net.egress': 'Network egress',
  secrets: 'Secret access',
  'db.write': 'Database mutation',
  billing: 'Billing / payment',
};

export type CapabilityCounts = Record<Capability, number>;

export interface ServerMeta {
  /** Server name from the MCP `initialize` result. */
  name: string;
  version: string;
  title?: string;
  /** Negotiated protocol version, or "unknown" for descriptor files. */
  protocolVersion: string;
  /** How the descriptors were obtained. */
  transport: 'stdio' | 'http' | 'descriptor';
  /** Command line or URL, never includes secret env values. */
  source: string;
  /** Free-form server instructions, if the server returned any. */
  instructions?: string;
}

export interface ToolCandidate {
  name: string;
  title?: string;
  description: string;
  inputSchema: unknown;
  outputSchema?: unknown;
  annotations?: {
    title?: string;
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
  };
}

export interface ResourceCandidate {
  uri: string;
  name?: string;
  description?: string;
  mimeType?: string;
}

export interface PromptCandidate {
  name: string;
  description?: string;
  arguments?: { name: string; description?: string; required?: boolean }[];
}

export interface RawSurface {
  server: ServerMeta;
  tools: ToolCandidate[];
  resources: ResourceCandidate[];
  prompts: PromptCandidate[];
}

export type EvidenceLocation =
  | 'name'
  | 'title'
  | 'description'
  | 'schema'
  | 'annotations'
  | 'server';

export interface Evidence {
  /** JSON-Pointer-ish path, e.g. `/inputSchema/properties/path`. */
  path: string;
  location: EvidenceLocation;
  /** The exact token or phrase that fired, truncated. */
  matched: string;
  /** Human readable explanation of why this token matters. */
  note?: string;
}

export interface CapabilityFinding {
  ruleId: string;
  capability: Capability;
  title: string;
  /** Base contribution to the tool risk score. */
  weight: number;
  evidence: Evidence[];
}

export type InjectionSeverity = 'high' | 'medium' | 'low';

export interface InjectionFinding {
  ruleId: string;
  title: string;
  severity: InjectionSeverity;
  location: EvidenceLocation;
  path: string;
  /** Matched text with control characters escaped. */
  excerpt: string;
  note: string;
}

export interface SchemaSignals {
  /** Object schema accepts unknown properties, or the schema is `any`-like. */
  openSchema: boolean;
  /** Parameters without upper bounds (no maximum / maxLength / maxItems / enum). */
  unbounded: Evidence[];
  /** Dangerous parameter names (command, url, path...). */
  dangerousParams: string[];
}

export interface ToolAssessment {
  tool: ToolCandidate;
  capabilities: Capability[];
  findings: CapabilityFinding[];
  injections: InjectionFinding[];
  schema: SchemaSignals;
  score: number;
  grade: RiskGrade;
  reasons: RiskReason[];
}

export type RiskGrade = 'minimal' | 'low' | 'moderate' | 'high' | 'critical';

export interface RiskReason {
  id: string;
  label: string;
  points: number;
}

export interface ServerAssessment {
  score: number;
  grade: RiskGrade;
  reasons: RiskReason[];
  capabilityCounts: CapabilityCounts;
  toolCount: number;
  flaggedToolCount: number;
  injectionCount: number;
}

export interface PolicyArgumentConstraint {
  allowGlob?: string[];
  denyGlob?: string[];
  allowHost?: string[];
  maxLength?: number;
  maximum?: number;
  maxItems?: number;
  deny?: boolean;
  note?: string;
}

export interface PolicyTool {
  decision: 'allow' | 'deny';
  capabilities: Capability[];
  risk: number;
  reason: string;
  constraints?: { arguments: Record<string, PolicyArgumentConstraint> };
}

export interface Policy {
  version: 1;
  profile: 'least-privilege';
  defaultDecision: 'deny';
  generatedAt: string;
  server: { name: string; version: string; transport: ServerMeta['transport'] };
  environment: Record<string, string>;
  summary: { allowed: number; denied: number; constrained: number };
  tools: Record<string, PolicyTool>;
}

export interface PolicyDiff {
  removed: { tool: string; reason: string; capabilities: Capability[] }[];
  restricted: {
    tool: string;
    keptCapabilities: Capability[];
    removedCapabilities: Capability[];
    constraints: string[];
  }[];
  unchanged: string[];
}

export interface SurfaceReport {
  schemaVersion: 1;
  generatedAt: string;
  tool: { name: string; version: string };
  server: ServerMeta;
  tools: ToolAssessment[];
  resources: (ResourceCandidate & { capabilities: Capability[]; injections: InjectionFinding[] })[];
  prompts: (PromptCandidate & { injections: InjectionFinding[] })[];
  assessment: ServerAssessment;
  policy: Policy;
  policyDiff: PolicyDiff;
  diagnostics: string[];
}

export type RegressionSeverity = 'fail' | 'warn' | 'info';

export interface RegressionFinding {
  id: string;
  severity: RegressionSeverity;
  title: string;
  detail: string;
  tool?: string;
  before?: string | number;
  after?: string | number;
}

export interface RegressionResult {
  ok: boolean;
  baselineGeneratedAt: string;
  currentGeneratedAt: string;
  summary: {
    addedTools: number;
    removedTools: number;
    capabilityChanges: number;
    schemaWidenings: number;
    riskIncreases: number;
    injectionChanges: number;
  };
  findings: RegressionFinding[];
}
