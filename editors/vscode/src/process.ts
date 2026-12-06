// Finds and runs the dewtrap binary. No `vscode` import.

import { spawn } from 'node:child_process';
import { statSync } from 'node:fs';
import * as path from 'node:path';

function isFile(p: string): boolean {
  try {
    return statSync(p).isFile();
  } catch {
    return false;
  }
}

/**
 * The absolute path of `cmd`: itself if absolute, else the first match on PATH. Relative paths and
 * relative PATH entries (`.`, empty) are refused: the process runs in the untrusted workspace, and
 * Windows would otherwise pick a `dewtrap.exe` planted there.
 */
export function resolveExecutable(
  cmd: string,
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): string | undefined {
  const p = platform === 'win32' ? path.win32 : path.posix;
  if (p.isAbsolute(cmd)) {
    return isFile(cmd) ? cmd : undefined;
  }
  if (cmd === '' || cmd.includes('/') || cmd.includes('\\')) {
    return undefined;
  }
  // Only .exe on Windows: Node refuses to spawn .cmd/.bat without a shell.
  const name = platform === 'win32' && !cmd.toLowerCase().endsWith('.exe') ? `${cmd}.exe` : cmd;
  for (const dir of (env.PATH ?? env.Path ?? '').split(p.delimiter)) {
    if (p.isAbsolute(dir) && isFile(p.join(dir, name))) {
      return p.join(dir, name);
    }
  }
  return undefined;
}

export interface RunOptions {
  cwd: string;
  timeoutMs: number;
  maxBytes: number;
  signal?: AbortSignal;
}

export interface RunResult {
  code: number | null;
  stdout: string;
  stderr: string;
}

/** Runs `bin` with an argument array (never a shell). Rejects on timeout, abort or output over `maxBytes`. */
export function run(bin: string, args: string[], o: RunOptions): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, {
      cwd: o.cwd,
      shell: false,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
      signal: o.signal,
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let bytes = 0;
    let failed: Error | undefined;
    const fail = (e: Error) => {
      failed ??= e;
      child.kill();
    };
    const timer = setTimeout(() => fail(new Error(`timed out after ${o.timeoutMs / 1000} s`)), o.timeoutMs);
    const collect = (into: Buffer[]) => (chunk: Buffer) => {
      bytes += chunk.length;
      if (bytes > o.maxBytes) {
        fail(new Error(`output over ${o.maxBytes} bytes`));
      } else {
        into.push(chunk);
      }
    };
    child.stdout.on('data', collect(out));
    child.stderr.on('data', collect(err));
    child.on('error', fail);
    child.on('close', (code) => {
      clearTimeout(timer);
      if (failed) {
        reject(failed);
      } else {
        resolve({ code, stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8') });
      }
    });
  });
}
