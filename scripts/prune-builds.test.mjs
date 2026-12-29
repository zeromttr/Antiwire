import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { pruneTarget, targetDirs, worktreePaths } from './prune-builds.mjs';

const CUTOFF = Date.UTC(2026, 0, 10);
const BEFORE = new Date(CUTOFF - 1000);
const AFTER = new Date(CUTOFF + 1000);

let root;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'prune-builds-'));
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

/** Writes `files` in a directory of `root`, all with these access and modification times. */
function output(path, { read, built }, files = ['fingerprint/lib-a', 'out/liba.rlib']) {
  const dir = join(root, path);
  for (const file of files) {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), '12345');
    utimesSync(join(dir, file), read, built);
  }
  utimesSync(dir, built, built);
  return dir;
}

describe('prune-builds', () => {
  test('deletes a crate that no build has read since the cutoff', () => {
    const unused = output('debug/build/a/0123456789abcdef', { read: BEFORE, built: BEFORE });
    const read = output('debug/build/a/1123456789abcdef', { read: AFTER, built: BEFORE });
    const built = output('debug/build/a/2123456789abcdef', { read: BEFORE, built: AFTER });

    expect(pruneTarget(root, CUTOFF)).toEqual({ deleted: 1, kept: 2, bytes: 10, errors: [] });
    expect([unused, read, built].map(existsSync)).toEqual([false, true, true]);
  });

  test('covers cross builds, other profiles and incremental sessions', () => {
    const unused = { read: BEFORE, built: BEFORE };
    const dirs = [
      output('release/build/a/0123456789abcdef', unused),
      output('x86_64-unknown-linux-gnu/debug/build/a/0123456789abcdef', unused),
      output('debug/incremental/a-0s1f2g3h', unused, ['s-session/query-cache.bin']),
    ];
    expect(pruneTarget(root, CUTOFF).deleted).toBe(dirs.length);
    expect(dirs.some(existsSync)).toBe(false);
  });

  test('leaves everything that is not a compiled crate', () => {
    const unused = { read: BEFORE, built: BEFORE };
    const dirs = [
      output('debug/examples', unused, ['demo.exe']),
      output('debug/build/a-0123456789abcdef', unused),
      output('debug/deps', unused, ['liba.rlib']),
      output('doc/a', unused, ['index.html']),
    ];
    expect(pruneTarget(root, CUTOFF)).toEqual({ deleted: 0, kept: 0, bytes: 0, errors: [] });
    expect(dirs.every(existsSync)).toBe(true);
  });

  test('reads the worktree paths git lists', () => {
    const porcelain =
      'worktree C:/My Projects/app\r\nHEAD 86c28b7\r\nbranch refs/heads/main\r\n\r\n' +
      'worktree /home/dev/app-fix\nHEAD 86c28b7\ndetached\n';
    expect(worktreePaths(porcelain)).toEqual(['C:/My Projects/app', '/home/dev/app-fix']);
  });

  test('finds the target directory beside each tracked lockfile', () => {
    const git = (...args) => execFileSync('git', args, { cwd: root });
    git('init', '--quiet');
    for (const workspace of ['daemon', 'daemon/packages/library', 'never-built', 'untracked']) {
      output(workspace, { read: AFTER, built: AFTER }, ['Cargo.lock']);
    }
    git('add', 'daemon', 'never-built');
    for (const workspace of ['daemon', 'daemon/packages/library', 'untracked']) {
      mkdirSync(join(root, workspace, 'target'));
    }
    const found = targetDirs(root).map((dir) => existsSync(dir) && dir.replaceAll('\\', '/'));
    expect(found).toHaveLength(2);
    expect(found[0]).toEndWith('/daemon/target');
    expect(found[1]).toEndWith('/daemon/packages/library/target');
  });
});
