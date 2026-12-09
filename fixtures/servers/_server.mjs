/**
 * Tiny MCP server used by the fixture servers in this directory.
 *
 * It implements only the read methods an auditor uses, over newline-delimited
 * JSON-RPC on stdio, and deliberately nothing else: no tool execution, no
 * sampling, no roots. Each fixture passes its own descriptors in.
 */

import { createInterface } from 'node:readline';

function write(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

function page(items, cursor, pageSize) {
  if (!pageSize || pageSize <= 0) return { items, nextCursor: undefined };
  const offset = cursor ? Number.parseInt(cursor, 10) : 0;
  const start = Number.isFinite(offset) && offset > 0 ? offset : 0;
  const slice = items.slice(start, start + pageSize);
  const next = start + pageSize < items.length ? String(start + pageSize) : undefined;
  return { items: slice, nextCursor: next };
}

export function serve({ serverInfo, instructions, tools = [], resources = [], prompts = [], pageSize = 0 }) {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

  rl.on('line', (line) => {
    const text = line.trim();
    if (text === '') return;
    let message;
    try {
      message = JSON.parse(text);
    } catch {
      return;
    }
    if (message.id === undefined || message.id === null) return; // notification
    const reply = (result) => write({ jsonrpc: '2.0', id: message.id, result });
    const fail = (code, msg) => write({ jsonrpc: '2.0', id: message.id, error: { code, message: msg } });
    const cursor = message.params?.cursor;

    switch (message.method) {
      case 'initialize':
        reply({
          protocolVersion: '2025-06-18',
          capabilities: { tools: {}, resources: {}, prompts: {} },
          serverInfo,
          ...(instructions ? { instructions } : {}),
        });
        break;
      case 'tools/list': {
        const { items, nextCursor } = page(tools, cursor, pageSize);
        reply({ tools: items, ...(nextCursor ? { nextCursor } : {}) });
        break;
      }
      case 'resources/list': {
        const { items, nextCursor } = page(resources, cursor, pageSize);
        reply({ resources: items, ...(nextCursor ? { nextCursor } : {}) });
        break;
      }
      case 'prompts/list': {
        const { items, nextCursor } = page(prompts, cursor, pageSize);
        reply({ prompts: items, ...(nextCursor ? { nextCursor } : {}) });
        break;
      }
      default:
        fail(-32601, `Method not found: ${message.method}`);
    }
  });
}
