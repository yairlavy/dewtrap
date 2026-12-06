// Builds the `dewtrap:ignore` comment for a line. dewtrap reads suppressions on the same line
// only, so the comment goes at the end of the flagged line. No `vscode` import.

import { clean } from './findings';

const HASH = ['#', ''] as const;
const SLASH = ['//', ''] as const;
const DASH = ['--', ''] as const;
const HTML = ['<!--', ' -->'] as const;
const BLOCK = ['/*', ' */'] as const;

// VS Code language IDs. Left out on purpose: json (no comments), and dotenv, properties and ini,
// where a trailing `#` can become part of the value.
const SYNTAX: Record<string, readonly [string, string]> = {
  python: HASH,
  shellscript: HASH,
  // shortcut: a trailing `#` is a comment in RUN shell form, not after ENV or exec-form RUN.
  dockerfile: HASH,
  makefile: HASH,
  yaml: HASH,
  'github-actions-workflow': HASH,
  toml: HASH,
  terraform: HASH,
  ruby: HASH,
  perl: HASH,
  r: HASH,
  powershell: HASH,
  elixir: HASH,
  javascript: SLASH,
  javascriptreact: SLASH,
  typescript: SLASH,
  typescriptreact: SLASH,
  jsonc: SLASH,
  c: SLASH,
  cpp: SLASH,
  csharp: SLASH,
  go: SLASH,
  rust: SLASH,
  java: SLASH,
  kotlin: SLASH,
  scala: SLASH,
  swift: SLASH,
  dart: SLASH,
  php: SLASH,
  scss: SLASH,
  less: SLASH,
  sql: DASH,
  lua: DASH,
  haskell: DASH,
  html: HTML,
  xml: HTML,
  markdown: HTML,
  css: BLOCK,
};

export function canSuppress(languageId: string): boolean {
  return Object.hasOwn(SYNTAX, languageId);
}

/** The reason as it can sit inside `reason="..."` in any comment style; empty if nothing is left. */
export function cleanReason(reason: string): string {
  return clean(reason, 200)
    .replace(/"|\*\/|-->/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export interface Insert {
  /** UTF-16 offset in the line. */
  offset: number;
  text: string;
}

/** Where and what to insert so `line` suppresses `ruleId`; undefined for an unknown language or empty reason. */
export function suppression(line: string, languageId: string, ruleId: string, reason: string): Insert | undefined {
  const why = cleanReason(reason);
  if (!canSuppress(languageId) || why === '') {
    return undefined;
  }
  const marker = 'dewtrap:ignore';
  const at = line.indexOf(marker);
  if (at >= 0) {
    // dewtrap reads only the first marker on a line, so add the ID to it instead of a second comment.
    const text = line.includes('reason="') ? ` ${ruleId}` : ` ${ruleId} reason="${why}"`;
    return { offset: at + marker.length, text };
  }
  const [open, close] = SYNTAX[languageId];
  const end = line.trimEnd().length;
  return { offset: end, text: `  ${open} ${marker} ${ruleId} reason="${why}"${close}` };
}
