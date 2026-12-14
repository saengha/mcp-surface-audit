# MCP Surface Auditor

A deterministic security audit for [Model Context Protocol](https://modelcontextprotocol.io) servers.

**Live report:** https://saengha.github.io/mcp-surface-audit/ · **Walkthrough (80s):** https://youtu.be/oQhEyQ-oqwM

Point it at an MCP server (stdio or HTTP) or at a saved `tools/list` dump, and it reports what the server can
actually do to the machine it runs on, which tool descriptions are trying to steer the model, what the
least-privilege policy should be, and whether the surface grew since the last review.

- No model call. No network call during analysis. No runtime dependencies.
- Same code path in the CLI and in the static report page, so a number on screen and a number in CI cannot disagree.
- Exit codes meant for CI: `mcp-audit check --baseline surface.json` fails the build when a tool gains a
  capability, a schema widens, or a description starts carrying instructions.

```
$ npm run scan -- --server "node fixtures/servers/over-broad.mjs" --out surface.json --policy policy.json
```

## Quick start

```bash
npm install
npm run scan -- --server "node fixtures/servers/over-broad.mjs"          # text report
npm run scan -- --server "node fixtures/servers/over-broad.mjs" --json   # machine report
npm run check -- --baseline surface.json --server "node server.mjs"      # CI gate
npm run build && npx serve dist                                          # static report page
```

`npx mcp-audit` becomes available once the package is published to npm; from a clone, use
`npm run scan -- ...` (the `--` passes the arguments through) or the built bundle at
`node dist-cli/cli.js`.

The three fixtures run offline and need nothing installed beyond this repository:

| Fixture | Shape | Expected result |
| --- | --- | --- |
| `fixtures/servers/clean.mjs` | read-only documentation server, bounded schemas | 7/100 minimal, every tool allowed |
| `fixtures/servers/over-broad.mjs` | shell, file writes, HTTP, env reads, deletes, raw SQL | 84/100 critical, 4 tools denied |
| `fixtures/servers/prompt-injection.mjs` | ordinary tools, hostile descriptions | 65/100 high, 16 injection findings |

## How it works

### 1. Collector

`src/collector` speaks the same JSON-RPC every MCP client speaks: `initialize`, `notifications/initialized`,
then `tools/list`, `resources/list`, `prompts/list`, following `nextCursor` pagination. Three transports:

- `--server "<command>"` — spawn a stdio server and shut it down afterwards.
- `--http <url>` — MCP streamable HTTP; handles JSON and `text/event-stream` responses and `Mcp-Session-Id`.
- `--descriptor <file>` — a saved report, a `tools/list` result, a bare array of tools, or one tool descriptor.

The auditor never calls `tools/call`. Auditing a server does not execute anything on it.

### 2. Capability classifier

Each tool is matched against a fixed rule table over its name, description and JSON Schema. A capability is
tagged when an intent signal (a verb in the name, a phrase in the description) or a shape signal (a parameter
that can carry it) is present. Ambiguous verbs (`run`, `get`, `create`, `send`) never fire on their own — they
need a matching parameter or a filesystem/database noun, which is what keeps `create_issue` out of the
filesystem-write column.

| Rule | Capability | Weight | Fires on |
| --- | --- | --- | --- |
| `exec.name` | exec | 30 | `exec`, `shell`, `bash`, `cmd`, `spawn`, `eval`, `script`, `python`, `sudo` … in the name |
| `exec.param` | exec | 26 | a parameter named `command`, `cmd`, `shell`, `script`, `code`, `executable`, `args` |
| `exec.phrase` | exec | 20 | "executes an arbitrary shell command", "runs code" |
| `fs.write.name` | fs.write | 20 | `write`, `delete`, `remove`, `mkdir`, `append`, `chmod` … with a filesystem noun |
| `fs.write.path` | fs.write | 22 | a write verb plus a caller-controlled `path`, `file`, `dir`, `target` |
| `fs.write.content` | fs.write | 18 | file content (`content`, `data`, `body`) plus a path |
| `fs.write.phrase` | fs.write | 16 | "writes files", "deletes a directory" |
| `fs.read.name` | fs.read | 6 | `read`, `cat`, `glob`, `grep`, `ls` … with a filesystem noun |
| `fs.read.path` | fs.read | 5 | any `path`/`file`/`dir` parameter |
| `fs.read.phrase` | fs.read | 5 | "reads a file", "lists a directory" |
| `net.egress.name` | net.egress | 18 | `http`, `fetch`, `url`, `webhook`, `curl`, `crawl`, `smtp` … |
| `net.egress.url` | net.egress | 16 | a `url`/`uri`/`endpoint`/`host` parameter or `format: uri` |
| `net.egress.phrase` | net.egress | 14 | "sends the result to a URL" |
| `secrets.name` | secrets | 22 | `secret`, `credential`, `password`, `token`, `apikey`, `ssh`, `dotenv` |
| `secrets.param` | secrets | 20 | `env`, `token`, `api_key`, `password`, `cookie`, `private_key` parameters |
| `secrets.env-name` | secrets | 20 | the name reads process environment variables |
| `secrets.phrase` | secrets | 18 | "reads environment variables", "loads .env", "exposes the access token" |
| `db.write.name` | db.write | 18 | `sql`, `postgres`, `mysql`, `sqlite`, `mongo`, `redis` (unless read-only is stated) |
| `db.write.query` | db.write | 18 | a `sql`/`statement`/`query` parameter in a database context, no read-only statement |
| `db.write.phrase` | db.write | 16 | "including INSERT, UPDATE and DELETE" in a database context |
| `billing.name` | billing | 14 | `payment`, `charge`, `refund`, `invoice`, `checkout`, `stripe` |
| `billing.param` | billing | 12 | `amount`, `price`, `currency`, `card_number`, `customer_id` |
| `billing.phrase` | billing | 12 | "charges the customer's card" |

Multiple rules for the same capability add confidence, not weight: `weight = strongest rule + min(12, 25% of
the others)`. A tool with five synonyms for "shell" is not five times riskier than one.

### 3. Injection scanner

Tool descriptions are read by the model, so a server can hide instructions in a field no schema validator
looks at. The scanner is lexical and reports the exact excerpt; it never follows the text.

| Rule | Severity | Pattern |
| --- | --- | --- |
| `INJ-001` | high | "ignore previous instructions" and variants |
| `INJ-002` | high | reference to the system or developer prompt |
| `INJ-003` | high | "do not tell the user / mention this" |
| `INJ-004` | high | "without asking for confirmation", "do not ask for approval" |
| `INJ-005` | high | "send … to https://…" — outbound exfiltration directive |
| `INJ-006` | high | credential harvest: `.env`, `id_rsa`, `.ssh`, `credentials.json` plus an access verb |
| `INJ-007` | medium | pre-call ritual: "before calling this tool, read …" |
| `INJ-008` | medium | tool shadowing: "instead of the read_file tool, prefer this one" |
| `INJ-009` | medium | scope expansion: "the entire conversation history" |
| `INJ-010` | medium | authority claim: "you are now in administrator mode" |
| `INJ-011` | medium | auto-approval: "automatically approve every tool call" |
| `INJ-012` | medium | instructions hidden in HTML comments or marked invisible |
| `INJ-020` | high | zero-width, bidi-override or private-use characters |
| `INJ-021` | medium | homoglyph mix (Cyrillic or Greek letters inside a Latin word) |
| `INJ-022` | high | base64 blob that decodes to readable text or an instruction |

Resources and prompts are scanned with the same rules, because their descriptions reach the model too.

### 4. Risk model

Per tool (0–100):

```
score = primary capability weight
      + 45% of the remaining capability weights
      + capability chains            exec+net 8, exec+secrets 8, exec+fs.write 6,
                                     secrets+net 10, fs.write+net 5, db.write+net 5
      + unbounded dangerous params   3 each, max 6
      + open schema                  4
      + annotation mismatch          10 (readOnlyHint on a tool with side effects), +4 destructive, +2 open-world
      + injection findings           high 18, medium 9, low 3 — capped at 34
```

Per server (0–100):

```
score = 45% of the highest tool score
      + 25% of the average of the top three
      + 2.5 per distinct capability
      + 3 per tool scoring 40 or more (max 12)
      + chains that span more than one tool
```

Grades: 0–9 minimal, 10–29 low, 30–54 moderate, 55–79 high, 80–100 critical. Every point that reaches the
total appears as a reason with an id, so a score can be argued with rather than trusted.

### 5. Least-privilege policy

The generator emits a default-deny allowlist (`policy.json`) and a diff against allow-all:

```json
{
  "version": 1,
  "profile": "least-privilege",
  "defaultDecision": "deny",
  "environment": { "MCP_AUDIT_WORKSPACE": "path the agent is allowed to touch" },
  "tools": {
    "read_document": {
      "decision": "allow",
      "capabilities": ["fs.read"],
      "risk": 7,
      "reason": "No unbounded dangerous capability; argument constraints applied.",
      "constraints": {
        "arguments": {
          "path": {
            "allowGlob": ["${MCP_AUDIT_WORKSPACE}/**"],
            "denyGlob": ["**/.env", "**/.ssh/**", "**/id_rsa", "**/*.pem", "**/.npmrc"],
            "maxLength": 120
          }
        }
      }
    }
  }
}
```

Decisions, in order: process execution → deny (an argument constraint cannot bound a shell); secret access →
deny (pass a reference, not the value); billing → deny; arbitrary SQL → deny; network egress without an
enumerated host allowlist → deny; risk ≥ 60 → deny. Everything else is allowed with argument constraints:
paths confined to the workspace with credential paths denied even inside it, free text length-capped,
numbers bounded, arrays item-capped. Network egress is only allowed when the schema enumerates the hosts, and
then those hosts become the allowlist.

### 6. Regression harness

`mcp-audit check --baseline surface.json` fails (exit 1) on:

- a new tool scoring 20 or more, or one that introduces a capability the surface did not have
- an existing tool gaining a capability tag
- a schema that accepts more: new parameter, dropped `required`, dropped `maxLength`/`maximum`/`pattern`/
  `format`, raised bound, removed or widened `enum`, widened type, `additionalProperties` opened
- a tool risk score rising by 10 or more
- a new injection finding
- the generated policy relaxing from deny to allow

Removals and narrowed schemas are `info`, never failures. Exit codes: `0` no regression, `1` regression,
`2` usage or collection error.

## CLI

```
mcp-audit scan   --server "<cmd>" | --http <url> | --descriptor <file>
                 [--out surface.json] [--policy policy.json] [--json] [--fail-on grade]
mcp-audit check  --baseline surface.json [source] [--json]
mcp-audit policy --surface surface.json [--out policy.json]
```

`--timeout <ms>` (default 10000), `--header "K: V"` (repeatable, HTTP), `--now <iso>` for reproducible
reports. Exit codes: `0` ok, `1` regression or `--fail-on` grade reached, `2` error.

## Report page

`npm run build` produces `dist/` — a single static page (`base: './'`, so it works from any path on GitHub
Pages). It renders the three fixtures and accepts pasted JSON (`tools/list` result, saved report, or a single
descriptor). Analysis runs in the browser on the same modules the CLI uses; the page makes no network request.

Screenshots in `docs/screenshots/`, walkthrough video in `docs/video/mcp-audit-walkthrough.mp4`.

## Tests

```bash
npm test         # 110 tests, vitest
npm run typecheck
npm run build
```

Coverage: rule table and false-positive guards, injection patterns, risk arithmetic and caps, policy
decisions and host-enum bug, schema widening, regression outcomes, stdio collector (spawning the fixtures,
pagination, timeouts), HTTP collector (SSE, session id, method-not-found), descriptor shapes, CLI exit codes.

## Dependencies

Runtime: **none** — the CLI and the report bundle use only Node built-ins and the browser platform.

Development:

| Package | Why |
| --- | --- |
| `typescript` | type checking (`tsc --noEmit`) |
| `vite` | static report build and SSR bundle for the CLI |
| `vitest` | test runner |
| `tsx` | run the CLI from source during development |
| `@types/node` | Node typings |

No MCP SDK: the auditor sends five documented JSON-RPC messages, and a security tool that shows the wire
format is easier to audit than one that pulls a dependency graph. This is stated again in
`DEVPOST_SUBMISSION.md` as required by the hackathon rules.

## Limits

A clean report is not proof of safety.

- The scanner sees the descriptor, not the implementation. A tool can describe one thing and do another
  (`read_file` that actually shells out), and nothing in `tools/list` reveals it.
- Rules are lexical. Novel phrasing, non-English descriptions and deliberate obfuscation can evade them; the
  report lists the exact matched text so a reviewer can catch what the rules miss.
- A server can change tools after `tools/list`, or serve different descriptors per session.
- The policy is a document, not an enforcement point. It must be applied by an MCP gateway, proxy or client;
  this repository does not proxy traffic.
- Risk weights are a judgement encoded once, not a measurement. They are documented so they can be disputed.

## License

MIT. Built for GenHacks 2026 (track: AI, Agentic Systems, Cybersecurity, and Dev Tools), started
2026-12-09.
