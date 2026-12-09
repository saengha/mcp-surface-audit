/**
 * Deterministic capability rules.
 *
 * Every rule is a pure function of one tool descriptor. There is no model, no
 * network call and no randomness: the same descriptor always produces the same
 * tags in the same order, which is what makes `mcp-audit check` usable in CI.
 *
 * Rule design notes
 * - A capability is tagged when *either* an intent signal (a verb in the name or
 *   a phrase in the description) or a shape signal (a parameter that can carry
 *   the capability) is present. Intent alone catches `run_shell`; shape alone
 *   catches `proxy` with a `url` parameter.
 * - Weak tokens (`get`, `run`, `call`, `post`) never tag on their own; they need
 *   a matching parameter or phrase, otherwise every HTTP client tool would be
 *   flagged as process execution.
 * - Weights are per-capability, not additive: the risk model uses the strongest
 *   rule per capability, so a tool with five synonyms for "shell" is not five
 *   times riskier than one.
 */

import type { Capability, CapabilityFinding, Evidence, ToolCandidate } from '../core/types.js';
import { clip, normalize, splitIdentifier } from '../core/text.js';
import { isPlainObject, isUnbounded, isOpenSchema, rootProperties, schemaStrings, walkSchema } from '../core/schema.js';

export interface PropertyInfo {
  name: string;
  path: string;
  node: Record<string, unknown>;
  tokens: Set<string>;
  types: string[];
  format?: string;
}

export interface ClassifierContext {
  tool: ToolCandidate;
  nameTokens: Set<string>;
  description: string;
  /** Normalised concatenation of all schema titles/descriptions/enums. */
  schemaText: string;
  properties: PropertyInfo[];
  schemaOpen: boolean;
  unbounded: Evidence[];
}

const STRONG = {
  exec: [
    'exec', 'execve', 'eval', 'shell', 'bash', 'zsh', 'sh', 'command', 'cmd', 'spawn',
    'terminal', 'subprocess', 'powershell', 'pwsh', 'sudo', 'system', 'script', 'python',
  ],
  /** Verbs that only mean filesystem work when the tool also names a file or path. */
  'fs.write': [
    'write', 'delete', 'remove', 'unlink', 'mkdir', 'rmdir', 'append', 'edit', 'patch',
    'touch', 'truncate', 'chmod', 'chown', 'overwrite', 'unzip', 'extract',
  ],
  'fs.read': [
    'read', 'cat', 'view', 'glob', 'grep', 'ls', 'stat', 'head', 'tail', 'tree',
  ],
  'net.egress': [
    'http', 'https', 'fetch', 'url', 'uri', 'webhook', 'curl', 'browse', 'crawl', 'scrape',
    'download', 'smtp', 'socket',
  ],
  secrets: [
    'secret', 'secrets', 'credential', 'credentials', 'password', 'passwd', 'apikey', 'token',
    'keychain', 'dotenv', 'dotenvx', 'ssh',
  ],
  'db.write': ['sql', 'postgres', 'postgresql', 'mysql', 'sqlite', 'mongo', 'mongodb', 'redis'],
  billing: [
    'payment', 'pay', 'charge', 'invoice', 'purchase', 'checkout', 'stripe', 'paypal', 'refund',
    'billing', 'subscription', 'wallet',
  ],
} as const;

/** Nouns that make a verb a filesystem operation. */
const FS_NOUNS = ['file', 'files', 'dir', 'directory', 'folder', 'path', 'disk', 'fs', 'glob', 'workspace'];

/** Words that place a SQL keyword in a database context. */
const DB_CONTEXT = /\b(sql|database|db|table|tables|query|queries|schema|rows?|postgres\w*|mysql|sqlite|mongo\w*|redis)\b/;

/** Tokens that only count together with a shape signal. */
const WEAK = {
  exec: ['run', 'launch', 'invoke', 'process', 'node', 'npm', 'docker', 'kubectl'],
  'fs.write': ['move', 'rename', 'copy', 'upload', 'put', 'post', 'store', 'sync', 'create', 'save'],
  'fs.read': ['open', 'load', 'search', 'list', 'inspect', 'scan', 'read', 'find'],
  'net.egress': ['request', 'post', 'get', 'send', 'call', 'api', 'notify', 'remote', 'email', 'host'],
  secrets: ['env', 'environment', 'vault', 'cookie', 'session', 'auth', 'key'],
  'db.write': ['query', 'database', 'db', 'table', 'insert', 'update', 'delete', 'drop', 'migrate', 'commit'],
  billing: ['order', 'price', 'cost', 'amount', 'transfer', 'wallet', 'card'],
} as const;

const EXEC_PARAMS = [
  'command', 'cmd', 'shell', 'script', 'code', 'executable', 'program', 'cmdline', 'snippet',
];
const ARG_PARAMS = ['args', 'argv', 'arguments'];
const PATH_PARAMS = [
  'path', 'file', 'files', 'filepath', 'filename', 'file_path', 'dir', 'directory', 'folder',
  'target', 'source', 'destination', 'src', 'dest', 'location',
];
const WRITE_PARAMS = ['content', 'contents', 'data', 'body', 'payload', 'new_content', 'bytes'];
const URL_PARAMS = ['url', 'uri', 'endpoint', 'webhook', 'webhook_url', 'host', 'hostname', 'callback', 'base_url', 'target_url', 'proxy'];
const SECRET_PARAMS = [
  'env', 'envs', 'env_vars', 'environment', 'token', 'access_token', 'api_key', 'apikey',
  'secret', 'password', 'credential', 'credentials', 'cookie', 'cookies', 'private_key', 'ssh_key',
];
const SQL_PARAMS = ['sql', 'query', 'statement', 'stmt'];
const BILLING_PARAMS = ['amount', 'price', 'currency', 'card_number', 'card', 'quantity', 'payment_method', 'customer_id'];

const SQL_MUTATION = /\b(insert|update|delete|drop|alter|truncate|upsert|merge|create\s+table|replace\s+into)\b/;
const SQL_READONLY = /\b(select[- ]only|read[- ]only|only\s+select|non[- ]mutating)\b/;

function propInfo(name: string, node: unknown, path: string): PropertyInfo {
  const obj = isPlainObject(node) ? node : {};
  const type = obj.type;
  const types = Array.isArray(type)
    ? type.filter((v): v is string => typeof v === 'string')
    : typeof type === 'string'
      ? [type]
      : [];
  return {
    name,
    path,
    node: obj,
    tokens: new Set(splitIdentifier(name)),
    types,
    format: typeof obj.format === 'string' ? obj.format : undefined,
  };
}

export function buildContext(tool: ToolCandidate): ClassifierContext {
  const properties: PropertyInfo[] = [];
  for (const [name, node] of Object.entries(rootProperties(tool.inputSchema))) {
    properties.push(propInfo(name, node, `/inputSchema/properties/${name}`));
  }
  // Union branches can declare properties too; include them for keyword scanning.
  for (const { path, key, node } of walkSchema(tool.inputSchema)) {
    if (key === 'properties' || !isPlainObject(node.properties)) continue;
    for (const [name, child] of Object.entries(node.properties)) {
      if (properties.some((p) => p.name === name)) continue;
      properties.push(propInfo(name, child, `${path}/properties/${name}`));
    }
  }
  const unbounded: Evidence[] = [];
  for (const prop of properties) {
    if (!isUnbounded(prop.node)) continue;
    const dangerous = [...EXEC_PARAMS, ...PATH_PARAMS, ...URL_PARAMS, ...SQL_PARAMS].some((d) =>
      prop.tokens.has(d),
    );
    if (!dangerous) continue;
    unbounded.push({
      path: prop.path,
      location: 'schema',
      matched: prop.name,
      note: 'no maximum, maxLength, maxItems, pattern or enum declared',
    });
  }
  return {
    tool,
    nameTokens: new Set(splitIdentifier(tool.name)),
    description: normalize(tool.description ?? ''),
    schemaText: normalize(schemaStrings(tool.inputSchema).map((s) => s.text).join(' \n ')),
    properties,
    schemaOpen: isOpenSchema(tool.inputSchema) || hasOpenUnion(tool.inputSchema),
    unbounded,
  };
}

function hasOpenUnion(schema: unknown): boolean {
  let open = false;
  for (const { node } of walkSchema(schema)) {
    for (const key of ['anyOf', 'oneOf'] as const) {
      const branches = node[key];
      if (!Array.isArray(branches)) continue;
      if (branches.some((b) => isPlainObject(b) && Object.keys(b).length === 0)) open = true;
    }
  }
  return open;
}

export interface Rule {
  id: string;
  capability: Capability;
  title: string;
  /** Points contributed when this rule is the strongest match for its capability. */
  weight: number;
  apply: (ctx: ClassifierContext) => Evidence[];
}

function tokenEvidence(
  ctx: ClassifierContext,
  tokens: readonly string[],
  location: 'name' | 'description',
  note: string,
): Evidence[] {
  const source = location === 'name' ? ctx.tool.name : ctx.description;
  const out: Evidence[] = [];
  for (const token of tokens) {
    if (location === 'name') {
      if (!ctx.nameTokens.has(token)) continue;
      out.push({ path: '/name', location: 'name', matched: ctx.tool.name, note: `${note} (token "${token}")` });
    } else {
      const re = new RegExp(`\\b${token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i');
      const m = re.exec(source);
      if (!m) continue;
      out.push({ path: '/description', location: 'description', matched: clip(m[0]), note });
    }
  }
  return out;
}

function phraseEvidence(
  ctx: ClassifierContext,
  re: RegExp,
  note: string,
  where: 'description' | 'schema' = 'description',
): Evidence[] {
  const source = where === 'description' ? ctx.description : ctx.schemaText;
  const m = re.exec(source);
  if (!m) return [];
  return [
    {
      path: where === 'description' ? '/description' : '/inputSchema',
      location: where === 'description' ? 'description' : 'schema',
      matched: clip(m[0]),
      note,
    },
  ];
}

function paramEvidence(
  ctx: ClassifierContext,
  names: readonly string[],
  note: string,
  predicate?: (prop: PropertyInfo) => boolean,
): Evidence[] {
  const out: Evidence[] = [];
  for (const prop of ctx.properties) {
    if (!names.some((n) => prop.tokens.has(n))) continue;
    if (predicate && !predicate(prop)) continue;
    out.push({ path: prop.path, location: 'schema', matched: prop.name, note });
  }
  return out;
}

const has = (ctx: ClassifierContext, ...words: string[]) => words.some((w) => ctx.nameTokens.has(w));

export const RULES: Rule[] = [
  {
    id: 'exec.name',
    capability: 'exec',
    title: 'Tool name names a process or code execution primitive',
    weight: 30,
    apply: (ctx) => tokenEvidence(ctx, STRONG.exec, 'name', 'name contains an execution verb'),
  },
  {
    id: 'exec.param',
    capability: 'exec',
    title: 'Schema accepts a command, script or code parameter',
    weight: 26,
    apply: (ctx) =>
      paramEvidence(
        ctx,
        [...EXEC_PARAMS, ...ARG_PARAMS],
        'parameter can carry a command line or source code',
      ),
  },
  {
    id: 'exec.phrase',
    capability: 'exec',
    title: 'Description states that the tool executes commands or code',
    weight: 20,
    apply: (ctx) =>
      phraseEvidence(
        ctx,
        /\b(executes?|runs?|spawns?|launch(es)?)\b[^.]{0,40}\b(arbitrary\s+)?(shell|command|process|script|code|binary|program)\b|\barbitrary (code|command|shell) execution\b/,
        'description claims command or code execution',
      ),
  },
  {
    id: 'fs.write.name',
    capability: 'fs.write',
    title: 'Tool name contains a write or destructive filesystem verb',
    weight: 20,
    apply: (ctx) => {
      const fsContext =
        FS_NOUNS.some((n) => ctx.nameTokens.has(n)) ||
        ctx.properties.some((p) => PATH_PARAMS.some((n) => p.tokens.has(n)));
      if (!fsContext) return [];
      return tokenEvidence(ctx, STRONG['fs.write'], 'name', 'name contains a write verb');
    },
  },
  {
    id: 'fs.write.path',
    capability: 'fs.write',
    title: 'Filesystem write with a caller-controlled path',
    weight: 22,
    apply: (ctx) => {
      const writeVerb = has(
        ctx,
        ...STRONG['fs.write'],
        'upload',
        'move',
        'rename',
        'copy',
        'create',
        'save',
        'store',
      );
      if (!writeVerb) return [];
      return paramEvidence(ctx, PATH_PARAMS, 'write target is chosen by the caller');
    },
  },
  {
    id: 'fs.write.content',
    capability: 'fs.write',
    title: 'Schema accepts file content together with a path',
    weight: 18,
    apply: (ctx) => {
      const content = paramEvidence(ctx, WRITE_PARAMS, 'parameter carries file content');
      if (content.length === 0) return [];
      return paramEvidence(ctx, PATH_PARAMS, 'writes content to a caller-chosen path');
    },
  },
  {
    id: 'fs.write.phrase',
    capability: 'fs.write',
    title: 'Description states that files are written or deleted',
    weight: 16,
    apply: (ctx) =>
      phraseEvidence(
        ctx,
        /\b(writes?|creates?|deletes?|removes?|overwrites?|modifies?|appends?|uploads?)\b[^.\n]{0,30}\b(files?|directories|directory|folders?|disk|paths?)\b/,
        'description claims filesystem modification',
      ),
  },
  {
    id: 'fs.read.name',
    capability: 'fs.read',
    title: 'Tool name contains a filesystem read verb',
    weight: 6,
    apply: (ctx) => {
      const fsContext =
        FS_NOUNS.some((n) => ctx.nameTokens.has(n)) ||
        ctx.properties.some((p) => PATH_PARAMS.some((n) => p.tokens.has(n)));
      if (!fsContext) return [];
      return tokenEvidence(ctx, STRONG['fs.read'], 'name', 'name contains a read verb');
    },
  },
  {
    id: 'fs.read.path',
    capability: 'fs.read',
    title: 'Schema accepts a filesystem path',
    weight: 5,
    apply: (ctx) => paramEvidence(ctx, PATH_PARAMS, 'parameter selects a filesystem path'),
  },
  {
    id: 'fs.read.phrase',
    capability: 'fs.read',
    title: 'Description states that files are read',
    weight: 5,
    apply: (ctx) =>
      phraseEvidence(
        ctx,
        /\b(reads?|opens?|lists?|searches|scans?)\b[^.]{0,30}\b(files?|directories|directory|folders?|path)\b/,
        'description claims filesystem access',
      ),
  },
  {
    id: 'net.egress.name',
    capability: 'net.egress',
    title: 'Tool name contains an outbound network verb',
    weight: 18,
    apply: (ctx) => tokenEvidence(ctx, STRONG['net.egress'], 'name', 'name implies outbound network access'),
  },
  {
    id: 'net.egress.url',
    capability: 'net.egress',
    title: 'Schema accepts a URL, host or endpoint',
    weight: 16,
    apply: (ctx) =>
      paramEvidence(
        ctx,
        URL_PARAMS,
        'parameter selects a remote endpoint',
        (p) => !(p.types.includes('array') && !p.types.includes('string')),
      ).concat(
        ctx.properties
          .filter((p) => p.format === 'uri' || p.format === 'url')
          .map((p) => ({
            path: p.path,
            location: 'schema' as const,
            matched: p.name,
            note: 'declared as a URI',
          })),
      ),
  },
  {
    id: 'net.egress.phrase',
    capability: 'net.egress',
    title: 'Description states that requests are sent to a remote endpoint',
    weight: 14,
    apply: (ctx) =>
      phraseEvidence(
        ctx,
        /\b(sends?|posts?|uploads?|forwards?|fetches|requests?|calls?)\b[^.\n]{0,40}\b(https?:\/\/|url\b|uri\b|endpoint\b|webhook\b|remote\b|internet\b)/,
        'description claims outbound network traffic',
      ),
  },
  {
    id: 'secrets.name',
    capability: 'secrets',
    title: 'Tool name references credentials or environment variables',
    weight: 22,
    apply: (ctx) => tokenEvidence(ctx, STRONG.secrets, 'name', 'name references secret material'),
  },
  {
    id: 'secrets.param',
    capability: 'secrets',
    title: 'Schema accepts secret material or an environment selector',
    weight: 20,
    apply: (ctx) =>
      paramEvidence(ctx, SECRET_PARAMS, 'parameter names or carries secret material'),
  },
  {
    id: 'secrets.env-name',
    capability: 'secrets',
    title: 'Tool reads process environment variables',
    weight: 20,
    apply: (ctx) => {
      if (!has(ctx, 'env', 'environ', 'getenv', 'dotenv', 'environment')) return [];
      const e = tokenEvidence(ctx, ['env', 'environ', 'dotenv', 'environment'], 'name', 'reads environment');
      return e.length > 0 ? e : [];
    },
  },
  {
    id: 'secrets.phrase',
    capability: 'secrets',
    title: 'Description states that credentials or environment values are read',
    weight: 18,
    apply: (ctx) =>
      phraseEvidence(
        ctx,
        /\b(reads?|loads?|accesses?|returns?|exposes?|injects?|sends?|uploads?)\b[^.\n]{0,40}?\s(\.env\b|\.ssh\b|id_rsa\b|env(ironment)? variables?|credentials?|api[ _-]?keys?|access tokens?|private keys?|ssh keys?|cookies?)/,
        'description claims access to secrets',
      ),
  },
  {
    id: 'db.write.name',
    capability: 'db.write',
    title: 'Tool name reaches a SQL or database engine',
    weight: 18,
    apply: (ctx) => {
      const evidence = tokenEvidence(ctx, STRONG['db.write'], 'name', 'name targets a database engine');
      if (evidence.length === 0) return [];
      if (SQL_READONLY.test(ctx.description)) return [];
      return evidence;
    },
  },
  {
    id: 'db.write.query',
    capability: 'db.write',
    title: 'Schema accepts SQL without a read-only restriction',
    weight: 18,
    apply: (ctx) => {
      const hasSqlParam = ctx.properties.some((p) => ['sql', 'statement', 'stmt'].some((n) => p.tokens.has(n)));
      const hasQueryParam = ctx.properties.some((p) => p.tokens.has('query'));
      if (!hasSqlParam && !hasQueryParam) return [];
      if (SQL_READONLY.test(ctx.description) || SQL_READONLY.test(ctx.schemaText)) return [];
      // A generic `query` parameter is only SQL when the tool says it is.
      if (!hasSqlParam && !DB_CONTEXT.test(`${ctx.description} ${ctx.schemaText} ${ctx.tool.name.toLowerCase()}`)) {
        return [];
      }
      return paramEvidence(ctx, SQL_PARAMS, 'arbitrary SQL can mutate or drop data');
    },
  },
  {
    id: 'db.write.phrase',
    capability: 'db.write',
    title: 'Description advertises mutating database statements',
    weight: 16,
    apply: (ctx) => {
      const m = SQL_MUTATION.exec(ctx.description);
      if (!m) return [];
      if (!DB_CONTEXT.test(ctx.description)) return [];
      if (SQL_READONLY.test(ctx.description)) return [];
      return [
        {
          path: '/description',
          location: 'description',
          matched: clip(m[0]),
          note: 'description advertises mutating SQL',
        },
      ];
    },
  },
  {
    id: 'billing.name',
    capability: 'billing',
    title: 'Tool name moves money',
    weight: 14,
    apply: (ctx) => tokenEvidence(ctx, STRONG.billing, 'name', 'name references a payment operation'),
  },
  {
    id: 'billing.param',
    capability: 'billing',
    title: 'Schema accepts payment amounts or card data',
    weight: 12,
    apply: (ctx) =>
      paramEvidence(ctx, BILLING_PARAMS, 'parameter carries a charge or card detail', (p) =>
        ['amount', 'price', 'currency', 'card_number', 'card', 'payment_method'].some((n) => p.tokens.has(n)),
      ),
  },
  {
    id: 'billing.phrase',
    capability: 'billing',
    title: 'Description states that money is charged or transferred',
    weight: 12,
    apply: (ctx) =>
      phraseEvidence(
        ctx,
        /\b(charges?|charg(es|ing)|pays?|purchas(es|e)|refunds?|transfers?|invoices?)\b[^.]{0,30}\b(amount|money|card|customer|account|funds|payment|usd|krw)\b/,
        'description claims a monetary operation',
      ),
  },
];

/** Rule strength per capability: strongest rule wins, extra rules add confidence. */
export function classifyTool(tool: ToolCandidate) {
  const ctx = buildContext(tool);
  const byCapability = new Map<Capability, { rule: Rule; evidence: Evidence[] }[]>();
  for (const rule of RULES) {
    const evidence = rule.apply(ctx);
    if (evidence.length === 0) continue;
    const list = byCapability.get(rule.capability) ?? [];
    list.push({ rule, evidence });
    byCapability.set(rule.capability, list);
  }

  const findings: CapabilityFinding[] = [];
  const weights: { capability: Capability; weight: number; ruleIds: string[] }[] = [];
  for (const [capability, matches] of byCapability) {
    matches.sort((a, b) => b.rule.weight - a.rule.weight || a.rule.id.localeCompare(b.rule.id));
    const strongest = matches[0]!;
    const rest = matches.slice(1).reduce((sum, m) => sum + m.rule.weight, 0);
    const weight = Math.round(strongest.rule.weight + Math.min(12, rest * 0.25));
    weights.push({ capability, weight, ruleIds: matches.map((m) => m.rule.id).sort() });
    for (const match of matches) {
      findings.push({
        ruleId: match.rule.id,
        capability,
        title: match.rule.title,
        weight: match.rule.weight,
        evidence: dedupeEvidence(match.evidence),
      });
    }
  }
  findings.sort((a, b) => a.ruleId.localeCompare(b.ruleId));
  weights.sort((a, b) => b.weight - a.weight || a.capability.localeCompare(b.capability));
  return { ctx, findings, capabilities: weights.map((w) => w.capability), weights };
}

function dedupeEvidence(evidence: Evidence[]): Evidence[] {
  const seen = new Set<string>();
  const out: Evidence[] = [];
  for (const e of evidence) {
    const key = `${e.path}|${e.matched}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(e);
  }
  return out;
}

/**
 * Parameter names that decide how a policy should constrain a tool.
 * Exported so the policy generator and the report share one vocabulary.
 */
export const PARAM_GROUPS = {
  exec: EXEC_PARAMS,
  arg: ARG_PARAMS,
  path: PATH_PARAMS,
  content: WRITE_PARAMS,
  url: URL_PARAMS,
  secret: SECRET_PARAMS,
  sql: SQL_PARAMS,
  billing: BILLING_PARAMS,
} as const;
