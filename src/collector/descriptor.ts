/**
 * Descriptor loader.
 *
 * The web page and the CI job both need to analyse descriptors that were captured
 * earlier, so this accepts every shape a user is likely to paste:
 *
 *   - a `surface.json` report produced by this tool
 *   - a raw `{ server, tools, resources, prompts }` dump
 *   - a `tools/list` result (`{ tools: [...] }` or `{ result: { tools: [...] } }`)
 *   - a bare array of tools
 *   - a single tool descriptor
 */

import type { PromptCandidate, RawSurface, ResourceCandidate, ServerMeta, ToolCandidate } from '../core/types.js';
import { isPlainObject } from '../core/schema.js';
import { CollectorError, toolsFromResult } from './protocol.js';

const FALLBACK_SERVER: ServerMeta = {
  name: 'pasted-descriptor',
  version: '0',
  protocolVersion: 'unknown',
  transport: 'descriptor',
  source: 'pasted JSON',
};

function normalizeTool(value: unknown): ToolCandidate | null {
  if (!isPlainObject(value)) return null;
  // A saved report stores the assessment; the descriptor is under `tool`.
  if (isPlainObject(value.tool)) return normalizeTool(value.tool);
  const parsed = toolsFromResult({ tools: [value] }).tools[0];
  return parsed ?? null;
}

function normalizeResources(value: unknown): ResourceCandidate[] {
  if (!Array.isArray(value)) return [];
  const out: ResourceCandidate[] = [];
  for (const item of value) {
    if (!isPlainObject(item) || typeof item.uri !== 'string') continue;
    out.push({
      uri: item.uri,
      ...(typeof item.name === 'string' ? { name: item.name } : {}),
      ...(typeof item.description === 'string' ? { description: item.description } : {}),
      ...(typeof item.mimeType === 'string' ? { mimeType: item.mimeType } : {}),
    });
  }
  return out;
}

function normalizePrompts(value: unknown): PromptCandidate[] {
  if (!Array.isArray(value)) return [];
  const out: PromptCandidate[] = [];
  for (const item of value) {
    if (!isPlainObject(item) || typeof item.name !== 'string') continue;
    const prompt: PromptCandidate = { name: item.name };
    if (typeof item.description === 'string') prompt.description = item.description;
    if (Array.isArray(item.arguments)) {
      prompt.arguments = item.arguments
        .filter((a): a is Record<string, unknown> => isPlainObject(a) && typeof a.name === 'string')
        .map((a) => ({
          name: a.name as string,
          ...(typeof a.description === 'string' ? { description: a.description } : {}),
        }));
    }
    out.push(prompt);
  }
  return out;
}

function normalizeServer(value: unknown): ServerMeta {
  if (!isPlainObject(value)) return { ...FALLBACK_SERVER };
  const info = isPlainObject(value.serverInfo) ? value.serverInfo : value;
  return {
    name: typeof info.name === 'string' ? info.name : FALLBACK_SERVER.name,
    version: typeof info.version === 'string' ? info.version : FALLBACK_SERVER.version,
    ...(typeof info.title === 'string' ? { title: info.title } : {}),
    protocolVersion: typeof value.protocolVersion === 'string' ? value.protocolVersion : FALLBACK_SERVER.protocolVersion,
    transport: 'descriptor',
    source: typeof value.source === 'string' ? value.source : FALLBACK_SERVER.source,
    ...(typeof value.instructions === 'string' ? { instructions: value.instructions } : {}),
  };
}

export function parseDescriptor(input: unknown, source = 'pasted JSON'): RawSurface & { diagnostics: string[] } {
  let value: unknown = input;
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value);
    } catch (error) {
      throw new CollectorError(`JSON parse error: ${(error as Error).message}`, 'parse');
    }
  }
  const diagnostics: string[] = [];

  // A report from this tool: the descriptors are nested per assessment.
  if (isPlainObject(value) && value.schemaVersion === 1 && Array.isArray(value.tools)) {
    const tools = value.tools.map(normalizeTool).filter((t): t is ToolCandidate => t !== null);
    return {
      server: { ...normalizeServer(value.server), transport: 'descriptor', source },
      tools,
      resources: normalizeResources(value.resources),
      prompts: normalizePrompts(value.prompts),
      diagnostics: ['loaded from a saved surface report'],
    };
  }

  if (Array.isArray(value)) {
    const tools = value.map(normalizeTool).filter((t): t is ToolCandidate => t !== null);
    if (tools.length === 0) throw new CollectorError('array contained no tool descriptors', 'parse');
    return { server: { ...FALLBACK_SERVER, source }, tools, resources: [], prompts: [], diagnostics };
  }

  if (!isPlainObject(value)) throw new CollectorError('descriptor is not an object or array', 'parse');

  // tools/list result, direct or wrapped in a JSON-RPC envelope.
  const listResult = isPlainObject(value.result) ? value.result : value;
  if (isPlainObject(listResult) && Array.isArray(listResult.tools)) {
    const tools = listResult.tools.map(normalizeTool).filter((t): t is ToolCandidate => t !== null);
    const server = isPlainObject(value.server) ? normalizeServer(value.server) : { ...FALLBACK_SERVER, source };
    return {
      server: { ...server, transport: 'descriptor', source },
      tools,
      resources: normalizeResources(value.resources ?? listResult.resources),
      prompts: normalizePrompts(value.prompts ?? listResult.prompts),
      diagnostics,
    };
  }

  // A single tool descriptor.
  const single = normalizeTool(value);
  if (single) {
    return { server: { ...FALLBACK_SERVER, source }, tools: [single], resources: [], prompts: [], diagnostics };
  }

  throw new CollectorError('could not find a tools array in this JSON', 'parse');
}
