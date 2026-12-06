import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';
import { resolveExecutable, run } from '../src/process';

const node = process.execPath;
const opts = { cwd: tmpdir(), timeoutMs: 10_000, maxBytes: 1024 * 1024 };

test('resolves on absolute PATH entries only', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'dewtrap-bin-'));
  const name = process.platform === 'win32' ? 'tool.exe' : 'tool';
  writeFileSync(path.join(dir, name), '');
  chmodSync(path.join(dir, name), 0o755);
  const env = { PATH: ['', '.', 'rel', dir].join(path.delimiter) };
  assert.equal(resolveExecutable('tool', env), path.join(dir, name));
  // A workspace-relative entry or a relative command never resolves, even if the file is there.
  const cwd = process.cwd();
  process.chdir(dir);
  try {
    assert.equal(resolveExecutable('tool', { PATH: '.' }), undefined);
    assert.equal(resolveExecutable(`./${name}`, env), undefined);
    assert.equal(resolveExecutable(`sub${path.sep}${name}`, env), undefined);
  } finally {
    process.chdir(cwd);
  }
  assert.equal(resolveExecutable('', env), undefined);
  assert.equal(resolveExecutable('missing', env), undefined);
  assert.equal(resolveExecutable(node, {}), node);
});

test('runs with an argument array, not a shell', async () => {
  const r = await run(node, ['-e', 'process.stdout.write(process.argv[1])', '$(echo hi); echo x'], opts);
  assert.equal(r.code, 0);
  assert.equal(r.stdout, '$(echo hi); echo x');
});

test('reports the exit code and stderr', async () => {
  const r = await run(node, ['-e', 'process.stderr.write("bad"); process.exit(2)'], opts);
  assert.deepEqual([r.code, r.stderr], [2, 'bad']);
});

test('caps output', async () => {
  await assert.rejects(
    run(node, ['-e', 'process.stdout.write("x".repeat(100000))'], { ...opts, maxBytes: 1000 }),
    /output over 1000 bytes/,
  );
});

test('times out', async () => {
  await assert.rejects(run(node, ['-e', 'setTimeout(() => {}, 60000)'], { ...opts, timeoutMs: 300 }), /timed out/);
});

test('can be aborted', async () => {
  const ctl = new AbortController();
  const p = run(node, ['-e', 'setTimeout(() => {}, 60000)'], { ...opts, signal: ctl.signal });
  ctl.abort();
  await assert.rejects(p, { name: 'AbortError' });
});

test('a missing binary rejects', async () => {
  await assert.rejects(run(path.join(tmpdir(), 'no-such-dewtrap-binary'), [], opts), /ENOENT/);
});
