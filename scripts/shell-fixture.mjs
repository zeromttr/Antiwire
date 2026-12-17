import { afterEach, beforeEach } from 'bun:test';
import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

export const inRepo = (path) => readFileSync(join(import.meta.dir, '..', path), 'utf8');

export const hasShell = (shell) => spawnSync(shell, ['-c', 'exit 0']).status === 0;

/** A temporary directory for each test, to run a shell script against stub programs in. */
export function shellFixture() {
  let dir;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'antiwire-script-'));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  /** A path inside the directory, as a shell reads it on every platform. */
  const at = (name) => join(dir, name).replaceAll('\\', '/');
  const exists = (name) => existsSync(at(name));
  const read = (name) => (exists(name) ? readFileSync(at(name), 'utf8').trim() : null);
  function write(name, content) {
    mkdirSync(dirname(at(name)), { recursive: true });
    writeFileSync(at(name), content);
  }
  function program(name, body) {
    write(name, `#!/bin/sh\n${body}\n`);
    chmodSync(at(name), 0o755);
  }
  /** What the stubs appended to `log`, line by line. */
  const log = () => read('log')?.split('\n') ?? [];
  return { at, exists, read, write, program, log };
}
