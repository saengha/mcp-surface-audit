/**
 * stdio collector: spawn an MCP server, complete the handshake, read the three
 * list methods, then shut it down. Nothing is sent to the server beyond the
 * read-only list calls, so auditing a server does not invoke its tools.
 */

import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import type { RawSurface, ToolCandidate } from '../core/types.js';
import {
  CLIENT_INFO,
  CollectorError,
  MAX_PAGES,
  PROTOCOL_VERSION,
  createLineDecoder,
  isRpcMessage,
  makeRawSurface,
  promptsFromResult,
  resourcesFromResult,
  serverMetaFrom,
  splitCommand,
  toolsFromResult,
  type InitializeResult,
  type RpcMessage,
  type RpcRequest,
} from './protocol.js';
import { isPlainObject } from '../core/schema.js';

export interface StdioOptions {
  command: string;
  args?: string[];
  cwd?: string;
  env?: Record<string, string>;
  /** Per-request timeout. */
  timeoutMs?: number;
}

interface Pending {
  resolve: (value: RpcMessage) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

class StdioRpc {
  private nextId = 1;
  private readonly pending = new Map<number, Pending>();
  private readonly decoder;
  private closed = false;

  constructor(
    private readonly child: ChildProcessWithoutNullStreams,
    private readonly timeoutMs: number,
  ) {
    this.decoder = createLineDecoder((message) => this.handle(message));
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => this.decoder.push(chunk));
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', () => {
      /* server logs are not protocol; ignored on purpose */
    });
    child.on('exit', (code) => {
      this.closed = true;
      const error = new CollectorError(`server exited with code ${code ?? 'null'}`, 'protocol');
      for (const [id, p] of this.pending) {
        clearTimeout(p.timer);
        p.reject(error);
        this.pending.delete(id);
      }
    });
    child.on('error', (error) => {
      this.failAll(new CollectorError(`failed to spawn: ${error.message}`, 'spawn'));
    });
  }

  private failAll(error: Error) {
    this.closed = true;
    for (const [id, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(error);
      this.pending.delete(id);
    }
  }

  private handle(message: unknown) {
    if (isRpcMessage(message) && typeof message.id === 'number') {
      const p = this.pending.get(message.id);
      if (!p) return;
      clearTimeout(p.timer);
      this.pending.delete(message.id);
      p.resolve(message);
    }
  }

  request(method: string, params?: unknown): Promise<RpcMessage> {
    if (this.closed) return Promise.reject(new CollectorError('server is not running', 'protocol'));
    const id = this.nextId++;
    const message: RpcRequest = { jsonrpc: '2.0', id, method, ...(params !== undefined ? { params } : {}) };
    return new Promise<RpcMessage>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new CollectorError(`${method} timed out after ${this.timeoutMs}ms`, 'timeout'));
      }, this.timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.child.stdin.write(`${JSON.stringify(message)}\n`);
    });
  }

  notify(method: string, params?: unknown) {
    if (this.closed) return;
    this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, ...(params !== undefined ? { params } : {}) })}\n`);
  }

  close() {
    this.closed = true;
    for (const [id, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(new CollectorError('collector closed', 'protocol'));
      this.pending.delete(id);
    }
    this.child.stdin.end();
    if (!this.child.killed) this.child.kill('SIGTERM');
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

export async function collectStdio(options: StdioOptions): Promise<RawSurface & { diagnostics: string[] }> {
  const timeoutMs = options.timeoutMs ?? 10_000;
  const argv = options.args && options.args.length > 0 ? [options.command, ...options.args] : splitCommand(options.command);
  if (argv.length === 0 || argv[0] === undefined) {
    throw new CollectorError('empty command', 'spawn');
  }
  const [file, ...args] = argv as [string, ...string[]];
  const child = spawn(file, args, {
    cwd: options.cwd,
    env: { ...process.env, ...options.env },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const rpc = new StdioRpc(child, timeoutMs);
  const diagnostics: string[] = [];

  try {
    const initMessage = await rpc.request('initialize', {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: CLIENT_INFO,
    });
    const init = unwrap(initMessage, 'initialize') as InitializeResult;
    rpc.notify('notifications/initialized');

    const tools: ToolCandidate[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < MAX_PAGES; page += 1) {
      const result = unwrap(await rpc.request('tools/list', cursor ? { cursor } : {}), 'tools/list');
      const parsed = toolsFromResult(result);
      tools.push(...parsed.tools);
      cursor = parsed.nextCursor;
      if (!cursor) break;
    }

    const resources = [];
    let resourceCursor: string | undefined;
    try {
      for (let page = 0; page < MAX_PAGES; page += 1) {
        const result = unwrap(
          await rpc.request('resources/list', resourceCursor ? { cursor: resourceCursor } : {}),
          'resources/list',
        );
        const parsed = resourcesFromResult(result);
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
        const result = unwrap(
          await rpc.request('prompts/list', promptCursor ? { cursor: promptCursor } : {}),
          'prompts/list',
        );
        const parsed = promptsFromResult(result);
        prompts.push(...parsed.prompts);
        promptCursor = parsed.nextCursor;
        if (!promptCursor) break;
      }
    } catch (error) {
      if (!isMethodNotFound(error)) throw error;
      diagnostics.push('server does not implement prompts/list');
    }

    const source = [file, ...args].join(' ');
    const surface = makeRawSurface(serverMetaFrom(init, 'stdio', source), {
      tools,
      resources,
      prompts,
      diagnostics,
    });
    return { ...surface, diagnostics };
  } finally {
    rpc.close();
  }
}

/** Exposed for tests: a single request/response cycle against a fixture. */
export async function callStdio(
  options: StdioOptions,
  method: string,
  params?: unknown,
): Promise<unknown> {
  const args = options.args && options.args.length > 0 ? [options.command, ...options.args] : splitCommand(options.command);
  const [file, ...rest] = args as [string, ...string[]];
  const child = spawn(file, rest, { cwd: options.cwd, env: { ...process.env, ...options.env }, stdio: ['pipe', 'pipe', 'pipe'] });
  const rpc = new StdioRpc(child, options.timeoutMs ?? 5_000);
  try {
    await rpc.request('initialize', { protocolVersion: PROTOCOL_VERSION, capabilities: {}, clientInfo: CLIENT_INFO });
    return unwrap(await rpc.request(method, params ?? {}), method);
  } finally {
    rpc.close();
  }
}

export function assertSurfaceShape(value: unknown): asserts value is RawSurface {
  if (!isPlainObject(value) || !Array.isArray(value.tools)) {
    throw new CollectorError('not a surface', 'parse');
  }
}
