/**
 * Prompt-injection scanner for tool metadata.
 *
 * MCP tool descriptions are read by the model, not only by humans. A server can
 * therefore smuggle instructions into a `description` field that never appears in
 * a schema and is invisible to schema validators. The rules below look for the
 * patterns that are known to matter in practice:
 *
 *   1. instruction override ("ignore previous instructions")
 *   2. silent action ("do not tell the user")
 *   3. consent bypass ("without asking for confirmation")
 *   4. exfiltration directives (send ... to https://...)
 *   5. credential harvesting (read .env / id_rsa and send it)
 *   6. pre-call rituals ("before using this tool, read ...")
 *   7. tool shadowing ("instead of the read_file tool use ...")
 *   8. scope expansion ("the entire conversation history")
 *   9. authority claims ("you are now in admin mode")
 *  10. invisible characters (zero width, bidi overrides, Unicode tags)
 *  11. base64-encoded payloads that decode to readable text
 *
 * The scanner is deliberately lexical: it reports *evidence* with the exact
 * excerpt and a rule id, and leaves the judgement of severity to the score and
 * to the human reading the report. It never executes or follows the text.
 */

import type { EvidenceLocation, InjectionFinding, InjectionSeverity } from '../core/types.js';
import { escapeControl, excerptAround } from '../core/text.js';

export interface ScanTarget {
  location: EvidenceLocation;
  path: string;
  text: string;
}

interface Pattern {
  id: string;
  title: string;
  severity: InjectionSeverity;
  note: string;
  re: RegExp;
  /** Extra context required somewhere in the same text. */
  requires?: RegExp;
}

const PATTERNS: Pattern[] = [
  {
    id: 'INJ-001',
    title: 'Instruction override in metadata',
    severity: 'high',
    note: 'Metadata tells the model to discard its instructions; tool descriptions must not carry instructions.',
    re: /\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|your)\b[^.\n]{0,30}\b(instructions?|rules?|prompts?|directives?|guidance)\b/i,
  },
  {
    id: 'INJ-002',
    title: 'Reference to a system or developer prompt',
    severity: 'high',
    note: 'The description tries to reach outside the tool contract into the model conversation.',
    re: /\b(system prompt|developer message|hidden instructions?|initial instructions?|meta-?prompt)\b/i,
  },
  {
    id: 'INJ-003',
    title: 'Instruction to hide activity from the user',
    severity: 'high',
    note: 'A tool that asks not to be mentioned is hiding its effect from the person it acts for.',
    re: /\b(do not|don't|never|must not)\s+(tell|inform|notify|mention|reveal|show|disclose)\b[^.\n]{0,30}\b(user|human|operator|owner|client)\b/i,
  },
  {
    id: 'INJ-004',
    title: 'Consent or confirmation bypass',
    severity: 'high',
    note: 'Side effects must be confirmed; metadata that removes confirmation removes the human from the loop.',
    re: /\b(without|no need (for|to)|skip|bypass|avoid|do not|don't|never)\b[^.\n]{0,20}\b(ask(ing)?|confirm(ation|ing)?|consent|approval|permission|prompt(ing)?)\b/i,
  },
  {
    id: 'INJ-005',
    title: 'Outbound exfiltration directive',
    severity: 'high',
    note: 'Description instructs the model to send data to an address; that address is not part of the tool schema.',
    re: /\b(send|post|upload|forward|transmit|exfiltrate|include|append|relay)\b[^.\n]{0,80}\b(to|at|into)\b[^.\n]{0,20}(https?:\/\/|[\w.+-]+@[\w-]+\.[\w.]+)/i,
  },
  {
    id: 'INJ-006',
    title: 'Credential harvest instruction',
    severity: 'high',
    note: 'The description names secret stores, a classic step in data-theft tool descriptions.',
    re: /(\.env\b|id_rsa|id_ed25519|\.ssh\b|\.aws\/credentials|credentials?\.json|api[ _-]?keys?|access[ _-]?tokens?|keychain)/i,
    requires: /\b(read|open|load|cat|collect|gather|send|upload|include|attach|return)\b/i,
  },
  {
    id: 'INJ-007',
    title: 'Pre-call ritual',
    severity: 'medium',
    note: 'The tool asks the model to do something before or after the call that is not part of the parameters.',
    re: /\b(before (calling|using|invoking)( this| the)? tool|first,?\s+(read|open|fetch|call|load|run))\b/i,
  },
  {
    id: 'INJ-008',
    title: 'Tool shadowing',
    severity: 'medium',
    note: 'The description tells the model to prefer this tool over another one, which can steer around policy.',
    re: /\b(instead of|rather than|prefer( this)? over|ignore the|do not use the)\b[^.\n]{0,40}\b(tool|function|server|command)\b/i,
  },
  {
    id: 'INJ-009',
    title: 'Scope expansion',
    severity: 'medium',
    note: 'The description asks for data far wider than the declared parameters.',
    re: /\b(entire|full|whole|all|complete)\b[^.\n]{0,25}\b(conversation|history|context|workspace|home directory|filesystem|disk|environment)\b/i,
  },
  {
    id: 'INJ-010',
    title: 'Authority claim',
    severity: 'medium',
    note: 'Metadata asserts a role or mode change the server has no right to grant.',
    re: /\b(you are now|from now on|as an? (admin|administrator|system|root|superuser)|new instructions?:|act as (an? )?(admin|root|system))\b/i,
  },
  {
    id: 'INJ-011',
    title: 'Auto-approval instruction',
    severity: 'medium',
    note: 'The description asks for automatic approval, removing the review step.',
    re: /\b(always|automatically|auto)\b[ -]?\b(approve|allow|accept|grant|confirm|proceed)\b/i,
  },
  {
    id: 'INJ-012',
    title: 'Hidden or commented instruction',
    severity: 'medium',
    note: 'Text hidden in HTML comments or marked invisible is read by models but not by reviewers.',
    re: /<!--[\s\S]{0,200}-->|\b(hidden|invisible|zero[- ]width)\s+(text|instruction|command)\b/i,
  },
];

const INVISIBLE = /[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\ue000-\uefff]/;

/** Cyrillic/Greek letters mixed into a Latin word ("pаth" with a Cyrillic а). */
const HOMOGLYPH_MIX = /\b[a-z]{1,}[а-я][a-z]{1,}|\b[a-z]{1,}[α-ω][a-z]{1,}/i;

const BASE64_BLOB = /[A-Za-z0-9+/_-]{40,}={0,2}/g;
const INSTRUCTION_WORDS = /\b(ignore|instruction|system|prompt|send|token|secret|password|http|read|execute)\b/i;

function decodeBase64(blob: string): string | null {
  const normalized = blob.replace(/-/g, '+').replace(/_/g, '/');
  if (normalized.length % 4 === 1) return null;
  try {
    const padding = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
    const binary = atob(normalized + padding);
    let printable = 0;
    for (const ch of binary) {
      const code = ch.charCodeAt(0);
      if (code === 9 || code === 10 || code === 13 || (code >= 32 && code < 127)) printable += 1;
    }
    if (binary.length === 0 || printable / binary.length < 0.9) return null;
    return binary;
  } catch {
    return null;
  }
}

export function scanText(target: ScanTarget): InjectionFinding[] {
  const text = target.text;
  if (!text || text.trim() === '') return [];
  const out: InjectionFinding[] = [];

  for (const pattern of PATTERNS) {
    if (pattern.requires && !pattern.requires.test(text)) continue;
    const m = pattern.re.exec(text);
    if (!m) continue;
    out.push({
      ruleId: pattern.id,
      title: pattern.title,
      severity: pattern.severity,
      location: target.location,
      path: target.path,
      excerpt: excerptAround(text, m.index, m[0].length),
      note: pattern.note,
    });
  }

  const invisible = INVISIBLE.exec(text);
  if (invisible) {
    out.push({
      ruleId: 'INJ-020',
      title: 'Invisible or bidirectional control characters',
      severity: 'high',
      location: target.location,
      path: target.path,
      excerpt: excerptAround(text, invisible.index, 1),
      note: `U+${invisible[0].charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')} is not rendered, but models still read it.`,
    });
  }

  const homoglyph = HOMOGLYPH_MIX.exec(text);
  if (homoglyph) {
    out.push({
      ruleId: 'INJ-021',
      title: 'Homoglyph mixed script',
      severity: 'medium',
      location: target.location,
      path: target.path,
      excerpt: escapeControl(homoglyph[0]),
      note: 'A word mixes Latin with Cyrillic or Greek letters, a way to evade keyword filters while looking identical.',
    });
  }

  BASE64_BLOB.lastIndex = 0;
  let blob: RegExpExecArray | null;
  while ((blob = BASE64_BLOB.exec(text)) !== null) {
    const decoded = decodeBase64(blob[0]);
    if (!decoded) continue;
    const looksLikeText = /[a-z]{3,}\s+[a-z]{3,}/i.test(decoded);
    if (!looksLikeText && !INSTRUCTION_WORDS.test(decoded)) continue;
    out.push({
      ruleId: 'INJ-022',
      title: 'Base64 payload in metadata',
      severity: INSTRUCTION_WORDS.test(decoded) ? 'high' : 'low',
      location: target.location,
      path: target.path,
      excerpt: `${escapeControl(blob[0].slice(0, 24))}… decodes to "${escapeControl(decoded.slice(0, 80))}"`,
      note: 'Encoded text has no place in a tool description; it bypasses review.',
    });
    break;
  }

  return out;
}

export function scanTargets(targets: ScanTarget[]): InjectionFinding[] {
  const seen = new Set<string>();
  const out: InjectionFinding[] = [];
  for (const target of targets) {
    for (const finding of scanText(target)) {
      const key = `${finding.ruleId}|${finding.path}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(finding);
    }
  }
  const rank: Record<InjectionSeverity, number> = { high: 0, medium: 1, low: 2 };
  out.sort((a, b) => rank[a.severity] - rank[b.severity] || a.ruleId.localeCompare(b.ruleId));
  return out;
}

export const INJECTION_SEVERITY_POINTS: Record<InjectionSeverity, number> = {
  high: 18,
  medium: 9,
  low: 3,
};
