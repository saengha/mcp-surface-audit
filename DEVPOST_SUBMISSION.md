# MCP Surface Auditor — Devpost submission

**Event:** GenHacks
**Track:** AI, Agentic Systems, Cybersecurity, and Dev Tools
**Project started:** 2026-12-09 (all code in this repository was written for this event)
**Repository:** https://github.com/saengha/mcp-surface-audit
**Live report page:** https://saengha.github.io/mcp-surface-audit/
**Devpost project:** https://devpost.com/software/mcp-surface-auditor
**Walkthrough video:** `docs/video/mcp-audit-walkthrough.mp4`
**License:** MIT

## Tagline

Audit an MCP server's tool surface before an agent connects to it: classify what it can do, find instructions
hidden in its descriptions, and generate the least-privilege policy that CI can enforce.

## What it does

MCP servers hand a model a list of tools. That list is a permission set, and today most teams review it by
reading JSON by hand. MCP Surface Auditor reads it for them, deterministically, and turns it into three
artifacts:

1. **A capability report.** Each tool is tagged with what it can actually reach — process execution,
   filesystem read/write, network egress, secret access, database mutation, billing — with the exact token or
   parameter that caused the tag, and a 0–100 risk score in which every point has a reason.
2. **An injection report.** Tool descriptions are prompt surface. The scanner finds instruction overrides,
   "do not tell the user", exfiltration directives, credential-harvest phrasing, tool-shadowing, base64
   payloads and invisible Unicode, and shows the matched excerpt with its location.
3. **A least-privilege policy and a regression gate.** `policy.json` denies shell execution, secret access,
   billing and raw SQL, confines filesystem access to a workspace with credential paths denied, and only
   allows network egress to hosts the schema enumerates. `mcp-audit check --baseline surface.json` fails CI
   when a tool gains a capability, a schema widens, risk rises, or an injection pattern appears.

The demo runs against three real stdio MCP servers in the repository: a clean read-only server, an over-broad
"ops toolbox" (shell, writes, HTTP, env reads, deletes, raw SQL), and a server whose tools look ordinary but
whose descriptions carry injection payloads.

## Why this, and why now

Agent frameworks increasingly connect to third-party MCP servers, and the review step has not kept up.
Schema validators check types, not intent: a `path` parameter is valid whether it points at `./notes.md` or
`~/.ssh/id_rsa`. Descriptions are never validated at all, yet they are the part the model trusts most.

MCP Surface Auditor is a supply-chain review tool, not a runtime firewall. It answers the question a security
reviewer asks before signing off — "what can this server do to my machine?" — and leaves a machine-checkable
artifact behind so the answer cannot silently change.

## How it was built

- **Collector** (`src/collector`): a dependency-free JSON-RPC client for stdio and streamable HTTP. It sends
  `initialize`, `notifications/initialized`, `tools/list`, `resources/list`, `prompts/list`, follows
  `nextCursor`, handles `text/event-stream` responses and `Mcp-Session-Id`. It never calls `tools/call`.
- **Classifier** (`src/classifier/rules.ts`): 23 deterministic rules over name, description and JSON Schema.
  Each rule returns evidence (path + matched token + note); a capability's weight is the strongest rule plus a
  capped confidence bonus. Ambiguous verbs require shape signals, which is what suppresses false positives
  such as a search `query` becoming SQL or `create_issue` becoming a file write.
- **Injection scanner** (`src/classifier/injection.ts`): 15 lexical rules plus Unicode and base64 analysis.
- **Risk model** (`src/risk/model.ts`): per-tool weighted sum and per-server peak/breadth/density/chain mix,
  both capped at 100, every contribution an explicit reason.
- **Policy generator** (`src/policy/generate.ts`): default-deny allowlist with argument constraints, plus a
  human-readable diff of what was removed and constrained.
- **Regression harness** (`src/harness/compare.ts`): structural schema comparison (new parameters, removed
  bounds, widened enums and types, opened `additionalProperties`) and capability/risk/injection deltas.
- **Report page** (`web/`): one static page, built with Vite, importing the same analysis modules as the CLI.
  Fixtures are shared JSON files, so the page and the spawnable servers cannot drift.

## Challenges

- **False positives are the product.** The first classifier tagged a documentation search tool as database
  mutation because its parameter was called `query`, and tagged `create_issue` as a filesystem write. Both
  are fixed with context requirements (filesystem nouns, database context) and both now have regression tests.
- **Knowing what a schema hides.** "No `maxLength`" is not visible in a table of parameters, but it decides
  whether a tool can be handed a 10 MB payload. The report surfaces unbounded dangerous parameters and open
  object schemas explicitly.
- **Policy decisions that are defensible in writing.** Every deny reason names the attack it prevents, e.g.
  "network egress with a caller-chosen destination and no host allowlist: this is a data-exfiltration channel".
- **A second, subtle bug the demo caught.** The host-allowlist extraction originally read *every* enum in the
  schema, so an HTTP tool's `method: ["GET","POST"]` became a host allowlist and the tool was allowed. The
  demo screenshot exposed it; it is fixed, and a test now pins the behaviour.

## What was verified

- `npm test`: 110 tests passing (classifier, injection, risk, policy, regression, stdio and HTTP collectors,
  descriptors, CLI).
- `npm run typecheck`: clean (`tsc --noEmit`, strict).
- `npm run build`: static page and single-file CLI bundle build clean.
- Headless Chromium against the built `dist/`: zero console errors, zero page errors, zero failed requests;
  all three fixtures and the paste-in JSON path exercised.
- Screenshots in `docs/screenshots/`, 90-second walkthrough in `docs/video/`.

## Built with

| Component | Version | Role |
| --- | --- | --- |
| Node.js | 22 | runtime for CLI and fixtures |
| TypeScript | 5.9 | language, checked with `tsc --noEmit` |
| Vite | 7 | static report build, SSR bundle for the CLI |
| Vitest | 3 | test runner |
| tsx | 4 | running the CLI from source in development |
| @types/node | 22 | Node typings |
| Chromium (chrome-headless-shell) | 1255 | screenshots and the recorded walkthrough |

Runtime dependencies: **none**. The MCP client is implemented directly against the published JSON-RPC
methods rather than through the MCP SDK; that is a deliberate choice (fewer moving parts in a security tool),
and it is disclosed here because the event asks for every library to be listed.

**AI tools used:** an AI coding assistant was used to draft and iterate on the implementation, the tests and
this text. Every rule, threshold and test was run locally against the fixtures in this repository; the
screenshots and video are of the built artifact, not a mock-up. No code was copied from any other project,
including the author's other hackathon entries; this repository was created for GenHacks on 2026-12-09.

## What's next

- Enforce the policy in a small local proxy so `policy.json` stops being only a document.
- Watch mode: re-collect on server restart and diff against the last reviewed surface.
- Compare two versions of a published MCP server by descriptor only, for registry review.
- SARIF output so findings land in GitHub code scanning next to the review that introduced them.
