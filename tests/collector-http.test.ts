import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { collectHttp } from '../src/collector/http.js';

/** A streamable-HTTP MCP endpoint that answers some calls over SSE. */
function handler(req: IncomingMessage, res: ServerResponse) {
  let body = '';
  req.on('data', (chunk) => {
    body += chunk;
  });
  req.on('end', () => {
    const message = JSON.parse(body) as { id?: number; method: string };
    if (message.id === undefined) {
      res.writeHead(202).end();
      return;
    }
    const reply = (result: unknown) => {
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id: message.id, result }));
    };
    switch (message.method) {
      case 'initialize':
        res.setHeader('mcp-session-id', 'test-session');
        reply({ protocolVersion: '2025-06-18', serverInfo: { name: 'http-fixture', version: '3.2.1' }, capabilities: {} });
        break;
      case 'tools/list':
        // Answer over SSE to exercise the event-stream branch.
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        res.write(
          `data: ${JSON.stringify({
            jsonrpc: '2.0',
            id: message.id,
            result: {
              tools: [
                { name: 'fetch_url', description: 'Fetch a URL.', inputSchema: { type: 'object', properties: { url: { type: 'string' } } } },
              ],
            },
          })}\n\n`,
        );
        res.end();
        break;
      case 'resources/list':
        res.writeHead(200, { 'content-type': 'application/json' }).end(
          JSON.stringify({ jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'Method not found' } }),
        );
        break;
      case 'prompts/list':
        reply({ prompts: [{ name: 'summarise', description: 'Summarise text.' }] });
        break;
      default:
        res.writeHead(200, { 'content-type': 'application/json' }).end(
          JSON.stringify({ jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'Method not found' } }),
        );
    }
  });
}

describe('HTTP collector', () => {
  let server: Server;
  let url: string;
  const seenSessionHeaders: (string | undefined)[] = [];

  beforeAll(async () => {
    server = createServer((req, res) => {
      seenSessionHeaders.push(req.headers['mcp-session-id'] as string | undefined);
      handler(req, res);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address() as AddressInfo;
    url = `http://127.0.0.1:${address.port}/mcp`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('collects tools over an event-stream response', async () => {
    const surface = await collectHttp({ url });
    expect(surface.server.name).toBe('http-fixture');
    expect(surface.server.version).toBe('3.2.1');
    expect(surface.tools.map((t) => t.name)).toEqual(['fetch_url']);
  });

  it('records a diagnostic when a list method is not implemented', async () => {
    const surface = await collectHttp({ url });
    expect(surface.diagnostics).toContain('server does not implement resources/list');
    expect(surface.prompts[0]?.name).toBe('summarise');
  });

  it('echoes the session id on requests after initialize', async () => {
    await collectHttp({ url });
    expect(seenSessionHeaders).toContain('test-session');
  });

  it('sends a protocol-version header', async () => {
    const surface = await collectHttp({ url });
    expect(surface.server.protocolVersion).toBe('2025-06-18');
  });

  it('fails with a clear error when the endpoint is unreachable', async () => {
    await expect(collectHttp({ url: 'http://127.0.0.1:1/mcp', timeoutMs: 800 })).rejects.toThrow(/HTTP request/);
  });
});
