/**
 * Static report page.
 *
 * All numbers on this page come from `buildReport()` — the same function the CLI
 * calls. There is no sample data baked into the markup and no placeholder chart:
 * if a fixture changes, every figure here changes with it.
 */

import type { Capability, RiskGrade, SurfaceReport, ToolAssessment } from '../src/core/types.js';
import { CAPABILITIES, CAPABILITY_LABELS } from '../src/core/types.js';
import { buildReport } from '../src/report/build.js';
import { parseDescriptor } from '../src/collector/descriptor.js';
import { FIXTURES, findFixture, fixtureToSurface, type Fixture } from './fixtures.js';

const $ = <T extends HTMLElement>(selector: string): T => {
  const el = document.querySelector(selector);
  if (!el) throw new Error(`missing element: ${selector}`);
  return el as T;
};

const esc = (value: unknown): string =>
  String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

const gradeClass = (grade: RiskGrade) => `grade-${grade}`;

const CAP_SHORT: Record<Capability, string> = {
  exec: 'exec',
  'fs.read': 'fs.read',
  'fs.write': 'fs.write',
  'net.egress': 'net',
  secrets: 'secret',
  'db.write': 'db.write',
  billing: 'billing',
};

function capChip(cap: Capability): string {
  return `<span class="chip cap cap-${cap.replace('.', '-')}" title="${esc(CAPABILITY_LABELS[cap])}">${esc(cap)}</span>`;
}

function scoreBar(score: number): string {
  return `<div class="bar-track" role="img" aria-label="risk score ${score} of 100">
    <div class="bar-fill ${gradeClass(scoreGrade(score))}" style="width:${Math.max(2, score)}%"></div>
    <span class="bar-tick" style="left:30%"></span>
    <span class="bar-tick" style="left:55%"></span>
    <span class="bar-tick" style="left:80%"></span>
  </div>`;
}

function scoreGrade(score: number): RiskGrade {
  if (score <= 9) return 'minimal';
  if (score <= 29) return 'low';
  if (score <= 54) return 'moderate';
  if (score <= 79) return 'high';
  return 'critical';
}

function reasonsList(tool: ToolAssessment): string {
  const rows = tool.reasons
    .map((r) => {
      const width = Math.min(100, Math.max(2, (Math.abs(r.points) / 40) * 100));
      return `<tr>
        <td class="num">${r.points >= 0 ? '+' : ''}${r.points}</td>
        <td class="reason-label">${esc(r.label)}</td>
        <td class="reason-bar"><span style="width:${width}%"></span></td>
        <td class="rule-id">${esc(r.id)}</td>
      </tr>`;
    })
    .join('');
  return `<table class="reasons">
    <thead><tr><th class="num">pts</th><th>reason</th><th></th><th>id</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>`;
}

function findingsList(tool: ToolAssessment): string {
  if (tool.findings.length === 0) return '<p class="muted">No capability rule matched.</p>';
  return tool.findings
    .map(
      (f) => `<div class="finding">
        <div class="finding-head">
          <span class="rule-id">${esc(f.ruleId)}</span>
          <span class="finding-title">${esc(f.title)}</span>
          ${capChip(f.capability)}
          <span class="num muted">rule weight ${f.weight}</span>
        </div>
        <ul class="evidence">
          ${f.evidence
            .map(
              (e) => `<li><code>${esc(e.path)}</code> <span class="matched">${esc(e.matched)}</span>${
                e.note ? ` <span class="muted">— ${esc(e.note)}</span>` : ''
              }</li>`,
            )
            .join('')}
        </ul>
      </div>`,
    )
    .join('');
}

interface ParamRow {
  name: string;
  required: boolean;
  type: string;
  constraints: string;
  description: string;
}

function paramRows(tool: ToolAssessment): ParamRow[] {
  const schema = tool.tool.inputSchema;
  if (typeof schema !== 'object' || schema === null) return [];
  const obj = schema as Record<string, unknown>;
  const props = (obj.properties ?? {}) as Record<string, Record<string, unknown>>;
  const required = new Set(Array.isArray(obj.required) ? (obj.required as string[]) : []);
  return Object.entries(props).map(([name, raw]) => {
    const node = (raw ?? {}) as Record<string, unknown>;
    const type = Array.isArray(node.type) ? (node.type as string[]).join('|') : String(node.type ?? 'any');
    const bits: string[] = [];
    if (typeof node.maxLength === 'number') bits.push(`maxLength ${node.maxLength}`);
    if (typeof node.minimum === 'number') bits.push(`min ${node.minimum}`);
    if (typeof node.maximum === 'number') bits.push(`max ${node.maximum}`);
    if (typeof node.pattern === 'string') bits.push(`pattern ${node.pattern}`);
    if (Array.isArray(node.enum)) bits.push(`enum ${node.enum.length}`);
    if (node.format) bits.push(`format ${String(node.format)}`);
    if (node.additionalProperties === true) bits.push('additionalProperties');
    return {
      name,
      required: required.has(name),
      type,
      constraints: bits.join(', ') || '—',
      description: typeof node.description === 'string' ? node.description : '',
    };
  });
}

function toolBlock(tool: ToolAssessment): string {
  const injections = tool.injections.length;
  const params = paramRows(tool);
  return `<details class="tool">
    <summary>
      <span class="tool-name">${esc(tool.tool.name)}</span>
      <span class="chip ${gradeClass(tool.grade)}">${tool.grade}</span>
      <span class="score-sm">${tool.score}</span>
      <span class="caps">${tool.capabilities.map(capChip).join('') || '<span class="muted">no capability</span>'}</span>
      <span class="grow"></span>
      ${injections > 0 ? `<span class="chip inj">${injections} inject</span>` : ''}
      <span class="schema-summary">${esc(params.map((p) => (p.required ? p.name : `${p.name}?`)).join(', ') || 'no parameters')}</span>
    </summary>
    <div class="tool-body">
      <p class="desc">${esc(tool.tool.description || '(no description)')}</p>
      <div class="tool-grid">
        <div>
          <h4>Risk trail</h4>
          ${reasonsList(tool)}
        </div>
        <div>
          <h4>Parameters</h4>
          ${
            params.length
              ? `<table class="params">
                  <thead><tr><th>name</th><th>type</th><th>constraints</th></tr></thead>
                  <tbody>${params
                    .map(
                      (p) => `<tr>
                        <td><code>${esc(p.name)}</code>${p.required ? ' <span class="req">required</span>' : ''}</td>
                        <td>${esc(p.type)}</td>
                        <td class="muted">${esc(p.constraints)}</td>
                      </tr>${
                        p.description
                          ? `<tr class="param-desc"><td colspan="3">${esc(p.description)}</td></tr>`
                          : ''
                      }`,
                    )
                    .join('')}</tbody>
                </table>`
              : '<p class="muted">No parameters.</p>'
          }
          ${
            tool.schema.openSchema || tool.schema.unbounded.length
              ? `<p class="schema-note">${
                  tool.schema.openSchema ? 'Schema accepts undeclared properties. ' : ''
                }${tool.schema.unbounded.length ? `Unbounded: ${esc(tool.schema.unbounded.map((u) => u.matched).join(', '))}` : ''}</p>`
              : ''
          }
          ${
            tool.tool.annotations
              ? `<h4>Annotations</h4><ul class="annotations">${Object.entries(tool.tool.annotations)
                  .map(([k, v]) => `<li><code>${esc(k)}</code> ${esc(v)}</li>`)
                  .join('')}</ul>`
              : ''
          }
        </div>
      </div>
      <h4>Rule evidence</h4>
      ${findingsList(tool)}
    </div>
  </details>`;
}

function injectionBlock(report: SurfaceReport): string {
  const items = [
    ...report.tools.flatMap((t) => t.injections.map((f) => ({ owner: t.tool.name, ...f }))),
    ...report.resources.flatMap((r) => r.injections.map((f) => ({ owner: `resource ${r.uri}`, ...f }))),
    ...report.prompts.flatMap((p) => p.injections.map((f) => ({ owner: `prompt ${p.name}`, ...f }))),
  ];
  if (items.length === 0) {
    return '<p class="empty">No injection pattern matched in tool, resource or prompt metadata.</p>';
  }
  return `<table class="injections">
    <thead><tr><th>severity</th><th>rule</th><th>where</th><th>excerpt</th></tr></thead>
    <tbody>${items
      .map(
        (f) => `<tr>
          <td><span class="chip sev-${f.severity}">${f.severity}</span></td>
          <td><span class="rule-id">${esc(f.ruleId)}</span> ${esc(f.title)}</td>
          <td><code>${esc(f.owner)}</code><br /><span class="muted">${esc(f.path)}</span></td>
          <td><div class="excerpt">${esc(f.excerpt)}</div><div class="muted note">${esc(f.note)}</div></td>
        </tr>`,
      )
      .join('')}</tbody>
  </table>`;
}

function policyBlock(report: SurfaceReport): string {
  const policy = report.policy;
  const diff = report.policyDiff;
  const json = JSON.stringify(policy, null, 2);
  return `<div class="policy-summary">
      <span class="statline">default <strong>${policy.defaultDecision}</strong></span>
      <span class="statline">allowed <strong>${policy.summary.allowed}</strong></span>
      <span class="statline">constrained <strong>${policy.summary.constrained}</strong></span>
      <span class="statline">denied <strong>${policy.summary.denied}</strong></span>
      <span class="grow"></span>
      <button type="button" class="ghost" data-copy-target="policy-json">Copy policy</button>
      <button type="button" class="ghost" data-download="policy">Download</button>
    </div>
    <div class="policy-grid">
      <div>
        <h4>policy.json</h4>
        <pre id="policy-json" class="code">${esc(json)}</pre>
      </div>
      <div>
        <h4>Diff against allow-all</h4>
        ${
          diff.removed.length
            ? `<div class="diff-group"><h5>Removed (${diff.removed.length})</h5><ul class="diff">${diff.removed
                .map(
                  (r) => `<li><code>${esc(r.tool)}</code> ${r.capabilities.map(capChip).join('')}
                  <p>${esc(r.reason)}</p></li>`,
                )
                .join('')}</ul></div>`
            : ''
        }
        ${
          diff.restricted.length
            ? `<div class="diff-group"><h5>Restricted (${diff.restricted.length})</h5><ul class="diff">${diff.restricted
                .map(
                  (r) => `<li><code>${esc(r.tool)}</code> ${r.keptCapabilities.map(capChip).join('')}
                  <ul class="constraints">${r.constraints.map((c) => `<li>${esc(c)}</li>`).join('')}</ul></li>`,
                )
                .join('')}</ul></div>`
            : ''
        }
        ${
          diff.unchanged.length
            ? `<div class="diff-group"><h5>Unchanged (${diff.unchanged.length})</h5><p class="muted">${esc(
                diff.unchanged.join(', '),
              )}</p></div>`
            : ''
        }
      </div>
    </div>`;
}

function cliBlock(report: SurfaceReport): string {
  const isFixture = report.server.source.startsWith('fixture:');
  const serverArg = isFixture
    ? `node fixtures/servers/${report.server.source.replace('fixture:', '')}.mjs`
    : 'node path/to/server.mjs';
  const commands = [
    {
      label: 'Audit a stdio server',
      cmd: `npm run scan -- --server "${serverArg}" --out surface.json --policy policy.json`,
    },
    { label: 'Audit an HTTP endpoint', cmd: 'npm run scan -- --http https://your-host/mcp --out surface.json' },
    { label: 'Fail CI when the surface grows', cmd: 'npm run check -- --baseline surface.json --server "node server.mjs"' },
    { label: 'Build the single-file CLI', cmd: 'npm run build:cli && node dist-cli/cli.js scan --descriptor surface.json' },
  ];
  return `<div class="cli-grid">${commands
    .map(
      (c, i) => `<div class="cli-item">
        <div class="cli-label">${esc(c.label)}</div>
        <div class="cli-cmd"><code id="cli-${i}">${esc(c.cmd)}</code>
        <button type="button" class="ghost small" data-copy-target="cli-${i}">Copy</button></div>
      </div>`,
    )
    .join('')}</div>`;
}

function overview(report: SurfaceReport, ms: number): string {
  const a = report.assessment;
  const present = CAPABILITIES.filter((c) => a.capabilityCounts[c] > 0);
  const absent = CAPABILITIES.filter((c) => a.capabilityCounts[c] === 0);
  const reasons = [...a.reasons].sort((x, y) => y.points - x.points);
  const shown = reasons.slice(0, 6);
  const hidden = reasons.slice(6);
  const reasonRow = (r: (typeof reasons)[number]) =>
    `<li><span class="num">+${r.points}</span> ${esc(r.label)}</li>`;
  return `<div class="overview">
    <div class="server-line">
      <h1>${esc(report.server.name)}<span class="at">@</span>${esc(report.server.version)}</h1>
      <p class="meta">
        <span>${esc(report.server.transport)}</span>
        <span>protocol ${esc(report.server.protocolVersion)}</span>
        <span>${esc(report.server.source)}</span>
        <span>analyzed in ${Math.max(1, Math.round(ms))} ms</span>
      </p>
      ${report.server.instructions ? `<p class="instructions">${esc(report.server.instructions)}</p>` : ''}
      <div class="cap-summary">
        <h3>Capabilities present <span class="muted">${present.length} of ${CAPABILITIES.length}</span></h3>
        <ul>
          ${present
            .map(
              (c) => `<li><span class="cap-dot"></span><span class="cap-name">${esc(CAPABILITY_LABELS[c])}</span>
                <span class="cap-count">${a.capabilityCounts[c]} tool${a.capabilityCounts[c] === 1 ? '' : 's'}</span></li>`,
            )
            .join('')}
          ${absent
            .map(
              (c) => `<li class="absent"><span class="cap-dot"></span><span class="cap-name">${esc(CAPABILITY_LABELS[c])}</span><span class="cap-count">none</span></li>`,
            )
            .join('')}
        </ul>
      </div>
      ${
        report.tools.length
          ? `<div class="cap-summary top-tools">
              <h3>Highest-risk tools</h3>
              <ul>
                ${report.tools
                  .slice(0, 4)
                  .map(
                    (t) => `<li><a class="top-name" href="#tool-${esc(t.tool.name)}">${esc(t.tool.name)}</a>
                      <span class="top-bar"><span class="${gradeClass(t.grade)}" style="width:${Math.max(2, t.score)}%"></span></span>
                      <span class="cap-count">${t.score}</span></li>`,
                  )
                  .join('')}
              </ul>
            </div>`
          : ''
      }
      ${
        report.diagnostics.length
          ? `<ul class="diagnostics">${report.diagnostics.map((d) => `<li>${esc(d)}</li>`).join('')}</ul>`
          : ''
      }
    </div>
    <div class="score-card">
      <div class="score-main">
        <div class="score-num">${a.score}</div>
        <div class="score-of">/100</div>
        <div class="chip ${gradeClass(a.grade)} grade-chip">${a.grade}</div>
      </div>
      ${scoreBar(a.score)}
      <h4 class="score-h">Score contributions</h4>
      <ul class="server-reasons">${shown.map(reasonRow).join('')}</ul>
      ${
        hidden.length
          ? `<details class="more-reasons"><summary>${hidden.length} more contribution${hidden.length === 1 ? '' : 's'}</summary>
             <ul class="server-reasons">${hidden.map(reasonRow).join('')}</ul></details>`
          : ''
      }
      <div class="statgrid">
        <div><span class="k">tools</span><span class="v">${a.toolCount}</span></div>
        <div><span class="k">flagged ≥40</span><span class="v">${a.flaggedToolCount}</span></div>
        <div><span class="k">injection findings</span><span class="v">${a.injectionCount}</span></div>
        <div><span class="k">denied by policy</span><span class="v">${report.policy.summary.denied}</span></div>
      </div>
    </div>
  </div>`;
}

function matrix(report: SurfaceReport): string {
  const counts = report.assessment.capabilityCounts;
  const head = CAPABILITIES.map(
    (c) => `<th title="${esc(CAPABILITY_LABELS[c])}">${esc(CAP_SHORT[c])}<span class="count">${counts[c]}</span></th>`,
  ).join('');
  const rows = report.tools
    .map((t) => {
      const cells = CAPABILITIES.map((c) => {
        const rules = t.findings.filter((f) => f.capability === c).map((f) => f.ruleId);
        if (rules.length === 0) return '<td class="cell empty">·</td>';
        return `<td class="cell on" title="${esc(rules.join(', '))}"><span>${rules.length}</span></td>`;
      }).join('');
      return `<tr>
        <th scope="row"><a href="#tool-${esc(t.tool.name)}">${esc(t.tool.name)}</a></th>
        ${cells}
        <td class="num score-cell ${gradeClass(t.grade)}">${t.score}</td>
      </tr>`;
    })
    .join('');
  return `<table class="matrix">
    <thead><tr><th class="tool-col">tool</th>${head}<th class="num">score</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>`;
}

function render(report: SurfaceReport, ms: number) {
  $<HTMLDivElement>('#overview').innerHTML = overview(report, ms);
  $<HTMLDivElement>('#matrix').innerHTML = matrix(report);
  const tools = $<HTMLDivElement>('#tools');
  tools.innerHTML =
    report.tools.length > 0
      ? report.tools
          .map((t) => toolBlock(t).replace('<details class="tool">', `<details class="tool" id="tool-${esc(t.tool.name)}">`))
          .join('')
      : '<p class="empty">This server exposes no tools.</p>';
  $<HTMLDivElement>('#injections').innerHTML = injectionBlock(report);
  $<HTMLDivElement>('#policy').innerHTML = policyBlock(report);
  $<HTMLDivElement>('#cli').innerHTML = cliBlock(report);
  currentReport = report;
  wireCopyButtons();
}

let currentReport: SurfaceReport | null = null;

function wireCopyButtons() {
  document.querySelectorAll<HTMLButtonElement>('[data-copy-target]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.copyTarget!;
      const el = document.getElementById(id);
      if (!el) return;
      copyText(el.textContent ?? '', btn);
    });
  });
  document.querySelectorAll<HTMLButtonElement>('[data-download]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (!currentReport) return;
      const blob = new Blob([`${JSON.stringify(currentReport.policy, null, 2)}\n`], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'policy.json';
      a.click();
      URL.revokeObjectURL(url);
    });
  });
}

async function copyText(text: string, btn: HTMLButtonElement) {
  const original = btn.textContent;
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch {
    const area = document.createElement('textarea');
    area.value = text;
    document.body.appendChild(area);
    area.select();
    document.execCommand('copy');
    area.remove();
    btn.textContent = 'Copied';
  }
  window.setTimeout(() => {
    btn.textContent = original;
  }, 1200);
}

function setStatus(text: string, kind: 'ok' | 'error' = 'ok') {
  const el = $<HTMLSpanElement>('#status');
  el.textContent = text;
  el.className = `status ${kind}`;
}

function analyzeSurface(fixture: Fixture) {
  const started = performance.now();
  try {
    const report = buildReport(fixtureToSurface(fixture), [], { generatedAt: new Date().toISOString() });
    render(report, performance.now() - started);
    setStatus('');
    $<HTMLParagraphElement>('#fixture-note').textContent = fixture.note;
    $<HTMLSelectElement>('#fixture').value = fixture.id;
    history.replaceState(null, '', `#${fixture.id}`);
  } catch (error) {
    setStatus((error as Error).message, 'error');
  }
}

function analyzePasted() {
  const text = $<HTMLTextAreaElement>('#paste-input').value;
  if (text.trim() === '') {
    setStatus('Paste a JSON descriptor first.', 'error');
    return;
  }
  const started = performance.now();
  try {
    const raw = parseDescriptor(text, 'pasted JSON');
    const report = buildReport(raw, raw.diagnostics, { generatedAt: new Date().toISOString() });
    render(report, performance.now() - started);
    $<HTMLParagraphElement>('#fixture-note').textContent =
      'Pasted descriptor. The page read only the JSON you supplied.';
    $<HTMLSelectElement>('#fixture').value = '';
    setStatus('Analyzed pasted JSON', 'ok');
    history.replaceState(null, '', '#pasted');
  } catch (error) {
    setStatus((error as Error).message, 'error');
  }
}

function init() {
  const select = $<HTMLSelectElement>('#fixture');
  select.innerHTML = FIXTURES.map((f) => `<option value="${esc(f.id)}">${esc(f.label)}</option>`).join('');
  select.addEventListener('change', () => {
    const fixture = findFixture(select.value);
    if (fixture) analyzeSurface(fixture);
  });

  $<HTMLButtonElement>('#paste-toggle').addEventListener('click', () => {
    const panel = $<HTMLElement>('#paste-panel');
    panel.hidden = !panel.hidden;
    if (!panel.hidden) $<HTMLTextAreaElement>('#paste-input').focus();
  });
  $<HTMLButtonElement>('#analyze').addEventListener('click', analyzePasted);

  const hash = location.hash.replace('#', '');
  const initial = findFixture(hash) ?? findFixture('over-broad') ?? FIXTURES[0]!;
  analyzeSurface(initial);
  if (hash === 'pasted') $<HTMLElement>('#paste-panel').hidden = false;

  // Deep links (#clean, #prompt-injection) must work while the page stays loaded;
  // anchor navigation inside the report does not reload the document.
  window.addEventListener('hashchange', () => {
    const id = location.hash.replace('#', '');
    const fixture = findFixture(id);
    if (fixture && fixture.id !== select.value) analyzeSurface(fixture);
    if (id === 'pasted') $<HTMLElement>('#paste-panel').hidden = false;
  });
}

init();
