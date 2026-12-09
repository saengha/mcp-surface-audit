import { describe, expect, it } from 'vitest';
import { fileURLToPath } from 'node:url';
import { collectStdio } from '../src/collector/stdio.js';
import { CollectorError, createLineDecoder, parseSseBody, splitCommand } from '../src/collector/protocol.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const node = process.execPath;
const server = (name: string) => `${node} fixtures/servers/${name}.mjs`;

describe('stdio collector', () => {
  it('completes the handshake and reads server metadata', async () => {
    const surface = await collectStdio({ command: server('clean'), cwd: root });
    expect(surface.server.name).toBe('docs-index');
    expect(surface.server.version).toBe('1.4.0');
    expect(surface.server.protocolVersion).toBe('2025-06-18');
    expect(surface.server.transport).toBe('stdio');
    expect(surface.server.instructions).toMatch(/Read-only/);
  });

  it('follows tools/list pagination to the last page', async () => {
    const surface = await collectStdio({ command: server('clean'), cwd: root });
    // The fixture serves two tools per page and has four.
    expect(surface.tools.map((t) => t.name)).toEqual([
      'search_docs',
      'read_document',
      'list_sections',
      'get_version',
    ]);
  });

  it('reads the over-broad fixture without invoking a tool', async () => {
    const surface = await collectStdio({ command: server('over-broad'), cwd: root });
    expect(surface.tools).toHaveLength(7);
    expect(surface.tools.some((t) => t.name === 'shell_exec')).toBe(true);
    expect(surface.diagnostics).toEqual([]);
  });

  it('reads resources and prompts when the server implements them', async () => {
    const surface = await collectStdio({ command: server('prompt-injection'), cwd: root });
    expect(surface.resources[0]?.uri).toBe('notes://onboarding/checklist');
    expect(surface.prompts[0]?.name).toBe('triage_issue');
  });

  it('rejects when the command does not exist', async () => {
    await expect(collectStdio({ command: 'definitely-not-a-real-binary-xyz', cwd: root, timeoutMs: 2000 })).rejects.toThrow(
      CollectorError,
    );
  });

  it('times out on a server that never answers', async () => {
    await expect(
      collectStdio({ command: `${node} -e "setInterval(()=>{},1000)"`, cwd: root, timeoutMs: 400 }),
    ).rejects.toThrow(/timed out/);
  });
});

describe('protocol helpers', () => {
  it('splits a quoted command line without a shell', () => {
    expect(splitCommand('node "server file.mjs" --flag')).toEqual(['node', 'server file.mjs', '--flag']);
    expect(splitCommand("node 'a b'")).toEqual(['node', 'a b']);
    expect(splitCommand('   ')).toEqual([]);
  });

  it('decodes newline-delimited JSON and ignores log lines', () => {
    const messages: unknown[] = [];
    const decoder = createLineDecoder((m) => messages.push(m));
    decoder.push('{"jsonrpc":"2.0","id":1,"result":{}}\nstarting server...\n{"jsonrpc":"2.0","id":2,');
    decoder.push('"result":{}}\n');
    expect(messages).toHaveLength(2);
  });

  it('parses SSE frames and skips keep-alives', () => {
    const body = ': keep-alive\n\ndata: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n\n';
    expect(parseSseBody(body)).toEqual([{ jsonrpc: '2.0', id: 1, result: { ok: true } }]);
  });
});
