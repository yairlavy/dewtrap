// Turns `dewtrap scan --format json` output into plain findings. No `vscode` import, so
// `node --test` can run it. Everything here comes from a scanned (untrusted) repository.

export const SEVERITIES = ['P0', 'P1', 'P2', 'P3'] as const;
export type Severity = (typeof SEVERITIES)[number];
export type Level = 'error' | 'warning' | 'information';

export interface Finding {
  /** Path inside the workspace folder, as `/`-free segments. */
  segments: string[];
  /** 0-based, as VS Code counts. */
  line: number;
  character: number;
  severity: Severity;
  ruleId: string;
  message: string;
}

export interface Report {
  findings: Finding[];
  warnings: string[];
}

const RULE_ID = /^[A-Z]+-[0-9]+$/;

/** Rule IDs are `FAMILY-NNN`; anything else is not used in a URL or written into a file. */
export function isRuleId(id: unknown): id is string {
  return typeof id === 'string' && RULE_ID.test(id);
}

export function docsUrl(ruleId: string): string {
  return `https://yairlavy.github.io/dewtrap/rules/${ruleId}/`;
}

export function level(s: Severity): Level {
  return s === 'P0' || s === 'P1' ? 'error' : s === 'P2' ? 'warning' : 'information';
}

/** Control characters and bidi overrides become spaces; long text is cut. */
export function clean(text: unknown, max = 500): string {
  const s = String(text ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, ' ');
  return s.length > max ? `${s.slice(0, max)}...` : s;
}

/** A relative `/`-separated path that stays inside the folder, else undefined. */
function segments(file: unknown): string[] | undefined {
  if (typeof file !== 'string' || file === '' || file.startsWith('/') || /^[A-Za-z]:/.test(file)) {
    return undefined;
  }
  const parts = file.split('/').filter((p) => p !== '' && p !== '.');
  return parts.length > 0 && !parts.includes('..') ? parts : undefined;
}

const positive = (n: unknown): n is number => Number.isSafeInteger(n) && (n as number) >= 1;

/** Parses the report and keeps findings at or above `minimum`. Throws on a report it cannot read. */
export function parseReport(stdout: string, minimum: Severity): Report {
  let doc: unknown;
  try {
    doc = JSON.parse(stdout);
  } catch {
    throw new Error('dewtrap printed something that is not JSON');
  }
  const r = doc as { schema_version?: unknown; findings?: unknown; config_warnings?: unknown };
  if (typeof doc !== 'object' || doc === null || r.schema_version !== 1 || !Array.isArray(r.findings)) {
    throw new Error('unsupported dewtrap JSON report (expected schema_version 1); update dewtrap or the extension');
  }
  const max = SEVERITIES.indexOf(minimum);
  const findings: Finding[] = [];
  for (const f of r.findings as Record<string, unknown>[]) {
    const segs = segments(f?.file);
    const sev = SEVERITIES.indexOf(f?.severity as Severity);
    if (!segs || sev < 0 || sev > max || !isRuleId(f.rule_id) || !positive(f.line) || !positive(f.column)) {
      continue;
    }
    const fix = clean(f.fix);
    findings.push({
      segments: segs,
      line: f.line - 1,
      // shortcut: dewtrap counts columns in chars, VS Code in UTF-16 units; off only after astral chars.
      character: f.column - 1,
      severity: SEVERITIES[sev],
      ruleId: f.rule_id,
      message: clean(f.message) + (fix ? `\nFix: ${fix}` : ''),
    });
  }
  const warnings = Array.isArray(r.config_warnings) ? r.config_warnings.map((w) => clean(w)) : [];
  return { findings, warnings };
}
