import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as path from 'node:path';
import { test } from 'node:test';
import { clean, docsUrl, isRuleId, level, parseReport } from '../src/findings';

// out/test/ -> repo root; the golden file is the CLI's real JSON output.
const golden = readFileSync(path.join(__dirname, '..', '..', '..', '..', 'tests', 'golden', 'findings.json'), 'utf8');

const report = (findings: unknown[]) => JSON.stringify({ schema_version: 1, findings, config_warnings: [] });
const finding = (over: Record<string, unknown> = {}) => ({
  file: 'a/b.py',
  line: 2,
  column: 9,
  severity: 'P1',
  rule_id: 'INJ-005',
  message: 'eval',
  fix: 'parse',
  ...over,
});

test('maps the golden report', () => {
  const r = parseReport(golden.replace(/\r\n/g, '\n'), 'P3');
  assert.equal(r.findings.length, 5);
  assert.deepEqual(r.findings[0], {
    segments: ['app', 'views.py'],
    line: 1,
    character: 11,
    severity: 'P0',
    ruleId: 'SEC-001',
    message:
      'AWS access key ID in source\nFix: Revoke the key, move it to a secret store or environment variable, and purge it from history.',
  });
});

test('minimum severity filters', () => {
  const sevs = parseReport(golden, 'P1').findings.map((f) => f.severity);
  assert.deepEqual(sevs, ['P0', 'P1']);
  assert.equal(parseReport(golden, 'P2').findings.length, 3);
});

test('severity levels', () => {
  assert.deepEqual(
    (['P0', 'P1', 'P2', 'P3'] as const).map(level),
    ['error', 'error', 'warning', 'information'],
  );
});

test('rejects what is not a schema 1 report', () => {
  assert.throws(() => parseReport('dewtrap: error: boom', 'P3'), /not JSON/);
  assert.throws(() => parseReport('{"schema_version":2,"findings":[]}', 'P3'), /schema_version 1/);
  assert.throws(() => parseReport('null', 'P3'), /schema_version 1/);
  assert.throws(() => parseReport('[]', 'P3'), /schema_version 1/);
});

test('skips hostile or malformed findings', () => {
  const bad = [
    finding({ file: '../../etc/passwd' }),
    finding({ file: 'a/../../x.py' }),
    finding({ file: '/etc/passwd' }),
    finding({ file: 'C:/Windows/x.py' }),
    finding({ file: '' }),
    finding({ file: 7 }),
    finding({ rule_id: 'INJ-005"><script>' }),
    finding({ rule_id: 'x/../../evil' }),
    finding({ severity: 'P9' }),
    finding({ line: 0 }),
    finding({ line: 1.5 }),
    finding({ column: '3' }),
    null,
    'str',
  ];
  assert.deepEqual(parseReport(report(bad), 'P3').findings, []);
  assert.deepEqual(parseReport(report([finding({ file: './a//b.py' })]), 'P3').findings[0].segments, ['a', 'b.py']);
});

test('control and bidi characters never reach the message', () => {
  const f = parseReport(report([finding({ message: 'a\u001b[31mb\u202ec\nd', fix: 'x'.repeat(2000) })]), 'P3').findings[0];
  assert.match(f.message, /^a \[31mb c d\nFix: x{500}\.\.\.$/);
  assert.equal(clean(undefined), '');
});

test('rule IDs and docs URLs', () => {
  assert.ok(isRuleId('CICD-004'));
  for (const bad of ['inj-005', 'INJ-', '-005', 'INJ-005 ', 'INJ-005\n', '../X-1', 5, undefined]) {
    assert.ok(!isRuleId(bad), String(bad));
  }
  assert.equal(docsUrl('SEC-001'), 'https://yairlavy.github.io/dewtrap/rules/SEC-001/');
});
