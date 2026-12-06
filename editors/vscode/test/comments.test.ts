import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canSuppress, cleanReason, suppression } from '../src/comments';

const apply = (line: string, lang: string, id = 'INJ-005', reason = 'constant input') => {
  const ins = suppression(line, lang, id, reason);
  return ins && line.slice(0, ins.offset) + ins.text + line.slice(ins.offset);
};

test('comment syntax per language', () => {
  assert.equal(apply('x = run(s)', 'python'), 'x = run(s)  # dewtrap:ignore INJ-005 reason="constant input"');
  assert.equal(apply('el.title = s;  ', 'typescript'), 'el.title = s;  // dewtrap:ignore INJ-005 reason="constant input"  ');
  assert.equal(apply('SELECT 1', 'sql'), 'SELECT 1  -- dewtrap:ignore INJ-005 reason="constant input"');
  assert.equal(apply('<a href=x>', 'html'), '<a href=x>  <!-- dewtrap:ignore INJ-005 reason="constant input" -->');
  assert.equal(apply('a{}', 'css'), 'a{}  /* dewtrap:ignore INJ-005 reason="constant input" */');
});

test('no quick fix where a trailing comment is unsafe or unknown', () => {
  for (const lang of ['json', 'dotenv', 'properties', 'plaintext', 'constructor', '__proto__']) {
    assert.ok(!canSuppress(lang), lang);
    assert.equal(suppression('x', lang, 'INJ-005', 'r'), undefined);
  }
});

test('an empty reason gives nothing', () => {
  assert.equal(suppression('x', 'python', 'INJ-005', ' "\n" '), undefined);
});

test('the reason cannot end the string or the comment', () => {
  assert.equal(cleanReason(' a"b\nc */ d --> e\u202e '), 'a b c d e');
  assert.equal(apply('<p>', 'html', 'WEB-001', 'x --> <script>'), '<p>  <!-- dewtrap:ignore WEB-001 reason="x <script>" -->');
});

test('adds the ID to an existing marker, since dewtrap reads only the first', () => {
  assert.equal(
    apply('x = run(s)  # dewtrap:ignore SEC-001', 'python'),
    'x = run(s)  # dewtrap:ignore INJ-005 reason="constant input" SEC-001',
  );
  assert.equal(
    apply('x = run(s)  # dewtrap:ignore SEC-001 reason="old"', 'python'),
    'x = run(s)  # dewtrap:ignore INJ-005 SEC-001 reason="old"',
  );
});
