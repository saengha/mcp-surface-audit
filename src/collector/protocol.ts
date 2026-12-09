/**
 * Minimal MCP client plumbing.
 *
 * The auditor talks to the same JSON-RPC methods every MCP client uses:
 * `initialize`, `notifications/initialized`, `tools/list`, `resources/list`,
 * `prompts/list`. It deliberately does not depend on an SDK: an audit tool that
 * pulls a large dependency graph to send five messages is harder to trust than
 * one that shows you the wire format.
 */

import type { PromptCandidate, RawSurface, ResourceCandidate, ServerMeta, ToolCandidate } from '../core/types.js';
import { isPlainObject } from '../core/schema.js';

export const PROTOCOL_VERSION = '2025-06-18';
export const CLIENT_INFO = { name: 'mcp-surface-audit', version: '0.1.0' };
export const MAX_PAGES = 20;

export interface RpcRequest {
  jsonrpc: '2.0';
  id: number;
  method: string;
  params?: unknown;
}

export interface RpcNotification {
  jsonrpc: '2.0';
  method: string;
  params?: unknown;
}

export interface RpcSuccess {
  jsonrpc: '2.0';
  id: number | string;
  result: unknown;
}

export interface RpcFailure {
  jsonrpc: '2.0';
  id: number | string | null;
  error: { code: number; message: string; data?: unknown };
}

export type RpcMessage = RpcSuccess | RpcFailure;

/** Incremental decoder for newline-delimited JSON (the MCP stdio framing). */
export function createLineDecoder(onMessage: (message: unknown) => void) {
  let buffer = '';
  return {
    push(chunk: string) {
      buffer += chunk;
      let index = buffer.indexOf('\n');
      while (index !== -1) {
        const line = buffer.slice(0, index).trim();
        buffer = buffer.slice(index + 1);
        if (line !== '') {
          try {
            onMessage(JSON.parse(line));
          } catch {
            // Servers sometimes log to stdout; malformed lines are not protocol.
          }
        }
        index = buffer.indexOf('\n');
      }
    },
    flush() {
      const rest = buffer.trim();
      buffer = '';
      if (rest === '') return;
      try {
        onMessage(JSON.parse(rest));
      } catch {
        /* ignore */
      }
    },
  };
}

/** Decoder for a `text/event-stream` body carrying JSON-RPC responses. */
export function parseSseBody(body: string): unknown[] {
  const messages: unknown[] = [];
  for (const block of body.split(/\r?\n\r?\n/)) {
    const data = block
      .split(/\r?\n/)
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice(5).trimStart())
      .join('\n');
    if (data === '') continue;
    try {
      messages.push(JSON.parse(data));
    } catch {
      /* ignore keep-alives and comments */
    }
  }
  return messages;
}

export function isRpcMessage(value: unknown): value is RpcMessage {
  if (!isPlainObject(value)) return false;
  if (value.jsonrpc !== '2.0') return false;
  if (value.id === undefined) return false;
  return 'result' in value || 'error' in value;
}

export interface InitializeResult {
  protocolVersion?: string;
  serverInfo?: { name?: string; version?: string; title?: string };
  instructions?: string;
  capabilities?: Record<string, unknown>;
}

export function serverMetaFrom(
  init: InitializeResult,
  transport: ServerMeta['transport'],
  source: string,
): ServerMeta {
  return {
    name: init.serverInfo?.name ?? 'unknown',
    version: init.serverInfo?.version ?? 'unknown',
    ...(init.serverInfo?.title ? { title: init.serverInfo.title } : {}),
    protocolVersion: init.protocolVersion ?? PROTOCOL_VERSION,
    transport,
    source,
    ...(init.instructions ? { instructions: init.instructions } : {}),
  };
}

export interface CollectedLists {
  tools: ToolCandidate[];
  resources: ResourceCandidate[];
  prompts: PromptCandidate[];
  diagnostics: string[];
}

function toolFrom(value: unknown): ToolCandidate | null {
  if (!isPlainObject(value) || typeof value.name !== 'string') return null;
  const tool: ToolCandidate = {
    name: value.name,
    description: typeof value.description === 'string' ? value.description : '',
    inputSchema: isPlainObject(value.inputSchema) ? value.inputSchema : { type: 'object', properties: {} },
  };
  if (typeof value.title === 'string') tool.title = value.title;
  if (value.outputSchema !== undefined) tool.outputSchema = value.outputSchema;
  if (isPlainObject(value.annotations)) {
    const a = value.annotations;
    tool.annotations = {
      ...(typeof a.title === 'string' ? { title: a.title } : {}),
      ...(typeof a.readOnlyHint === 'boolean' ? { readOnlyHint: a.readOnlyHint } : {}),
      ...(typeof a.destructiveHint === 'boolean' ? { destructiveHint: a.destructiveHint } : {}),
      ...(typeof a.idempotentHint === 'boolean' ? { idempotentHint: a.idempotentHint } : {}),
      ...(typeof a.openWorldHint === 'boolean' ? { openWorldHint: a.openWorldHint } : {}),
    };
  }
  return tool;
}

export function toolsFromResult(result: unknown): { tools: ToolCandidate[]; nextCursor?: string } {
  if (!isPlainObject(result)) return { tools: [] };
  const list = Array.isArray(result.tools) ? result.tools : [];
  const tools = list.map(toolFrom).filter((t): t is ToolCandidate => t !== null);
  return { tools, nextCursor: typeof result.nextCursor === 'string' ? result.nextCursor : undefined };
}

export function resourcesFromResult(result: unknown): { resources: ResourceCandidate[]; nextCursor?: string } {
  if (!isPlainObject(result)) return { resources: [] };
  const list = Array.isArray(result.resources) ? result.resources : [];
  const resources: ResourceCandidate[] = [];
  for (const item of list) {
    if (!isPlainObject(item) || typeof item.uri !== 'string') continue;
    resources.push({
      uri: item.uri,
      ...(typeof item.name === 'string' ? { name: item.name } : {}),
      ...(typeof item.description === 'string' ? { description: item.description } : {}),
      ...(typeof item.mimeType === 'string' ? { mimeType: item.mimeType } : {}),
    });
  }
  return { resources, nextCursor: typeof result.nextCursor === 'string' ? result.nextCursor : undefined };
}

export function promptsFromResult(result: unknown): { prompts: PromptCandidate[]; nextCursor?: string } {
  if (!isPlainObject(result)) return { prompts: [] };
  const list = Array.isArray(result.prompts) ? result.prompts : [];
  const prompts: PromptCandidate[] = [];
  for (const item of list) {
    if (!isPlainObject(item) || typeof item.name !== 'string') continue;
    const prompt: PromptCandidate = { name: item.name };
    if (typeof item.description === 'string') prompt.description = item.description;
    if (Array.isArray(item.arguments)) {
      prompt.arguments = item.arguments
        .filter((a): a is Record<string, unknown> => isPlainObject(a) && typeof a.name === 'string')
        .map((a) => ({
          name: a.name as string,
          ...(typeof a.description === 'string' ? { description: a.description } : {}),
          ...(typeof a.required === 'boolean' ? { required: a.required } : {}),
        }));
    }
    prompts.push(prompt);
  }
  return { prompts, nextCursor: typeof result.nextCursor === 'string' ? result.nextCursor : undefined };
}

/** Normalises whatever the caller supplied into the RawSurface the auditor needs. */
export function makeRawSurface(
  server: ServerMeta,
  lists: CollectedLists,
): RawSurface {
  return { server, tools: lists.tools, resources: lists.resources, prompts: lists.prompts };
}

export class CollectorError extends Error {
  constructor(
    message: string,
    readonly kind: 'spawn' | 'protocol' | 'timeout' | 'http' | 'parse',
  ) {
    super(message);
    this.name = 'CollectorError';
  }
}

/** Splits a shell-ish command string without invoking a shell. */
export function splitCommand(input: string): string[] {
  const parts: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i]!;
    if (quote) {
      if (ch === quote) quote = null;
      else current += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current !== '') {
        parts.push(current);
        current = '';
      }
      continue;
    }
    current += ch;
  }
  if (current !== '') parts.push(current);
  return parts;
}
