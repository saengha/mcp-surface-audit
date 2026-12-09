/**
 * HTTP collector for the MCP "streamable HTTP" transport.
 *
 * One POST per JSON-RPC message; the server answers either with a JSON body or
 * with a `text/event-stream` that carries the response as a `data:` frame. The
 * `Mcp-Session-Id` header, when present, is echoed on later requests.
 */

import type { RawSurface, ToolCandidate } from '../core/types.js';
import {
  CLIENT_INFO,
  CollectorError,
  MAX_PAGES,
  PROTOCOL_VERSION,
  isRpcMessage,
  makeRawSurface,
  parseSseBody,
  promptsFromResult,
  resourcesFromResult,
  serverMetaFrom,
  toolsFromResult,
  type InitializeResult,
  type RpcMessage,
} from './protocol.js';
import { isPlainObject } from '../core/schema.js';

export interface HttpOptions {
  url: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
}

class HttpRpc {
  private nextId = 1;
  private sessionId: string | undefined;

  constructor(
    private readonly url: string,
    private readonly baseHeaders: Record<string, string>,
    private readonly timeoutMs: number,
  ) {}

  private headers(): Record<string, string> {
    return {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      'mcp-protocol-version': PROTOCOL_VERSION,
      ...this.baseHeaders,
      ...(this.sessionId ? { 'mcp-session-id': this.sessionId } : {}),
    };
  }

  async send(method: string, params?: unknown, id?: number): Promise<RpcMessage | null> {
    const body: Record<string, unknown> = { jsonrpc: '2.0', method };
    if (id !== undefined) body.id = id;
    if (params !== undefined) body.params = params;

    let response: Response;
    try {
      response = await fetch(this.url, {
        method: 'POST',
        headers: this.headers(),
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new CollectorError(`HTTP request to ${this.url} failed: ${message}`, 'http');
    }

    const session = response.headers.get('mcp-session-id');
    if (session) this.sessionId = session;

    if (id === undefined) {
      // Notification: a 202 with no body is the expected answer.
      if (!response.ok && response.status !== 202) {
        throw new CollectorError(`notification ${method} rejected with HTTP ${response.status}`, 'http');
      }
      return null;
    }
    if (!response.ok) {
      const text = await response.text().catch(() => '');
      throw new CollectorError(`HTTP ${response.status} for ${method}: ${text.slice(0, 200)}`, 'http');
    }

    const contentType = response.headers.get('content-type') ?? '';
    const text = await response.text();
    const candidates: unknown[] = contentType.includes('text/event-stream')
      ? parseSseBody(text)
      : [safeJson(text)];
    for (const candidate of candidates) {
      if (isRpcMessage(candidate)) return candidate;
      if (isPlainObject(candidate) && 'error' in candidate) return candidate as unknown as RpcMessage;
      if (isPlainObject(candidate) && 'result' in candidate && candidate.id === undefined) {
        return { jsonrpc: '2.0', id, result: candidate.result } as RpcMessage;
      }
    }
    throw new CollectorError(`no JSON-RPC response to ${method} in HTTP body`, 'protocol');
  }

  request(method: string, params?: unknown): Promise<RpcMessage> {
    return this.send(method, params, this.nextId++) as Promise<RpcMessage>;
  }
}

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function unwrap(message: RpcMessage, method: string): unknown {
  if ('error' in message) {
    throw new CollectorError(`${method} failed: ${message.error.message} (${message.error.code})`, 'protocol');
  }
  return message.result;
}

function isMethodNotFound(error: unknown): boolean {
  return error instanceof CollectorError && /\(-32601\)/.test(error.message);
}

export async function collectHttp(options: HttpOptions): Promise<RawSurface & { diagnostics: string[] }> {
  const rpc = new HttpRpc(options.url, options.headers ?? {}, options.timeoutMs ?? 10_000);
  const diagnostics: string[] = [];

  const init = unwrap(
    await rpc.request('initialize', {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: CLIENT_INFO,
    }),
    'initialize',
  ) as InitializeResult;

  await rpc.send('notifications/initialized');

  const tools: ToolCandidate[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const parsed = toolsFromResult(unwrap(await rpc.request('tools/list', cursor ? { cursor } : {}), 'tools/list'));
    tools.push(...parsed.tools);
    cursor = parsed.nextCursor;
    if (!cursor) break;
  }

  const resources = [];
  let resourceCursor: string | undefined;
  try {
    for (let page = 0; page < MAX_PAGES; page += 1) {
      const parsed = resourcesFromResult(
        unwrap(await rpc.request('resources/list', resourceCursor ? { cursor: resourceCursor } : {}), 'resources/list'),
      );
      resources.push(...parsed.resources);
      resourceCursor = parsed.nextCursor;
      if (!resourceCursor) break;
    }
  } catch (error) {
    if (!isMethodNotFound(error)) throw error;
    diagnostics.push('server does not implement resources/list');
  }

  const prompts = [];
  let promptCursor: string | undefined;
  try {
    for (let page = 0; page < MAX_PAGES; page += 1) {
      const parsed = promptsFromResult(
        unwrap(await rpc.request('prompts/list', promptCursor ? { cursor: promptCursor } : {}), 'prompts/list'),
      );
      prompts.push(...parsed.prompts);
      promptCursor = parsed.nextCursor;
      if (!promptCursor) break;
    }
  } catch (error) {
    if (!isMethodNotFound(error)) throw error;
    diagnostics.push('server does not implement prompts/list');
  }

  const surface = makeRawSurface(serverMetaFrom(init, 'http', options.url), {
    tools,
    resources,
    prompts,
    diagnostics,
  });
  return { ...surface, diagnostics };
}
