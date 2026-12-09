/** Text utilities shared by the classifier and the injection scanner. */

const WORD_BOUNDARY = /[^a-zA-Z0-9]+/;

/** `read_file`, `readFile`, `ReadFile` -> `['read', 'file']`. */
export function splitIdentifier(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(WORD_BOUNDARY)
    .map((v) => v.toLowerCase())
    .filter(Boolean);
}

export function tokenSet(name: string): Set<string> {
  return new Set(splitIdentifier(name));
}

/** Lower-cased description with collapsed whitespace. */
export function normalize(text: string): string {
  return text.replace(/\s+/g, ' ').trim().toLowerCase();
}

/** Escapes characters that would otherwise be invisible or reorder output. */
export function escapeControl(text: string): string {
  return text
    .replace(/[\u0000-\u001f\u007f]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`)
    .replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g, (c) => {
      return `<U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}>`;
    })
    .replace(/[\ue000-\uf8ff]/g, (c) => `<private-use U+${c.charCodeAt(0).toString(16).toUpperCase()}>`);
}

export function excerptAround(text: string, index: number, length: number, radius = 40): string {
  const start = Math.max(0, index - radius);
  const end = Math.min(text.length, index + length + radius);
  const prefix = start > 0 ? '…' : '';
  const suffix = end < text.length ? '…' : '';
  return escapeControl(prefix + text.slice(start, end) + suffix).replace(/\s+/g, ' ');
}

/** Truncate a token for evidence display. */
export function clip(text: string, max = 80): string {
  const flat = text.replace(/\s+/g, ' ').trim();
  return flat.length <= max ? flat : `${flat.slice(0, max - 1)}…`;
}
