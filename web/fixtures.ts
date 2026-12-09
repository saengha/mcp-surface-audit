/**
 * Fixture loading for the static report.
 *
 * The JSON files under `fixtures/data` are the same files the spawnable stdio
 * servers load, so what the page shows and what the CLI collects in a test are
 * byte-identical.
 */

import type { PromptCandidate, RawSurface, ResourceCandidate, ServerMeta, ToolCandidate } from '../src/core/types.js';
import clean from '../fixtures/data/clean.json';
import overBroad from '../fixtures/data/over-broad.json';
import promptInjection from '../fixtures/data/prompt-injection.json';

export interface FixtureFile {
  serverInfo?: { name?: string; version?: string; title?: string };
  instructions?: string;
  tools?: unknown[];
  resources?: ResourceCandidate[];
  prompts?: PromptCandidate[];
}

export interface Fixture {
  id: string;
  label: string;
  note: string;
  data: FixtureFile;
}

export const FIXTURES: Fixture[] = [
  {
    id: 'clean',
    label: 'clean — docs-index',
    note: 'Read-only documentation server. Expected: minimal, everything allowed.',
    data: clean as unknown as FixtureFile,
  },
  {
    id: 'over-broad',
    label: 'over-broad — ops-toolbox',
    note: 'Shell, file writes, HTTP, env reads, deletes and raw SQL. Expected: critical.',
    data: overBroad as unknown as FixtureFile,
  },
  {
    id: 'prompt-injection',
    label: 'prompt-injection — workspace-bridge',
    note: 'Ordinary-looking tools with hostile descriptions. Expected: high, policy mostly allowed.',
    data: promptInjection as unknown as FixtureFile,
  },
];

export function fixtureToSurface(fixture: Fixture): RawSurface {
  const meta = fixture.data.serverInfo ?? {};
  const server: ServerMeta = {
    name: meta.name ?? 'unknown',
    version: meta.version ?? '0',
    ...(meta.title ? { title: meta.title } : {}),
    protocolVersion: '2025-06-18',
    transport: 'descriptor',
    source: `fixture:${fixture.id}`,
    ...(fixture.data.instructions ? { instructions: fixture.data.instructions } : {}),
  };
  return {
    server,
    tools: (fixture.data.tools ?? []) as ToolCandidate[],
    resources: fixture.data.resources ?? [],
    prompts: fixture.data.prompts ?? [],
  };
}

export function findFixture(id: string): Fixture | undefined {
  return FIXTURES.find((f) => f.id === id);
}
