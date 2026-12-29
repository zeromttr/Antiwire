#!/usr/bin/env node
/**
 * Deletes compiled crates that no build has used for a week, in every worktree of a repository.
 *
 *   node scripts/prune-builds.mjs                this repository
 *   node scripts/prune-builds.mjs <repository>   the one at that path
 *
 * Cargo keeps every crate it ever compiled: a version bump or a dependency update builds a new
 * set beside the old one. Each is a directory of its own, `build/<package>/<hash>`, whose files
 * Cargo reads whenever a build needs the crate, so their access times say when it was last used.
 * Where the file system does not record access times, a crate goes a week after it was built. A
 * build that needs a deleted crate compiles it again.
 *
 * A scheduled task should run a copy from outside the repository, because the branch that is
 * checked out may not have this script.
 */

import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, rmSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const UNUSED_DAYS = 7;

/** The paths in the output of `git worktree list --porcelain`. */
export function worktreePaths(porcelain) {
  return [...porcelain.matchAll(/^worktree (.+?)\r?$/gmu)].map((match) => match[1]);
}

/** The `target` directory of every Cargo workspace in every worktree of `repository`. */
export function targetDirs(repository) {
  const git = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8' });
  return worktreePaths(git(repository, 'worktree', 'list', '--porcelain'))
    .filter((worktree) => existsSync(worktree))
    .flatMap((worktree) =>
      git(worktree, 'ls-files', '-z', '*Cargo.lock')
        .split('\0')
        .filter(Boolean)
        .map((lock) => join(worktree, dirname(lock), 'target')),
    )
    .filter((target) => existsSync(target));
}

/** The directories in `dir`, without links. None when it does not exist. */
function subdirs(dir) {
  if (!existsSync(dir)) {
    return [];
  }
  return readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => ({ name: entry.name, path: join(dir, entry.name) }));
}

/** Every compiled crate and incremental session directory in a `target` directory. */
function buildOutputs(target) {
  const inTarget = subdirs(target);
  // `target/<profile>`, or `target/<triple>/<profile>` for a cross build.
  const profiles = [...inTarget, ...inTarget.flatMap(({ path }) => subdirs(path))];
  return profiles.flatMap(({ path }) => [
    ...subdirs(join(path, 'build'))
      .flatMap((pkg) => subdirs(pkg.path))
      .filter(({ name }) => /^[0-9a-f]{16}$/u.test(name)),
    ...subdirs(join(path, 'incremental')),
  ]);
}

/** When a file in `dir` was last read or written, and the size of them all. */
function usage(dir) {
  let lastUsed = statSync(dir).mtimeMs;
  let bytes = 0;
  for (const entry of readdirSync(dir, { recursive: true, withFileTypes: true })) {
    if (entry.isFile()) {
      const { atimeMs, mtimeMs, size } = statSync(join(entry.parentPath, entry.name));
      lastUsed = Math.max(lastUsed, atimeMs, mtimeMs);
      bytes += size;
    }
  }
  return { lastUsed, bytes };
}

/** Deletes what no build has used since `cutoff` (in milliseconds) from a `target` directory. */
export function pruneTarget(target, cutoff) {
  const result = { deleted: 0, kept: 0, bytes: 0, errors: [] };
  for (const { path } of buildOutputs(target)) {
    try {
      const { lastUsed, bytes } = usage(path);
      if (lastUsed >= cutoff) {
        result.kept += 1;
        continue;
      }
      // First, because Cargo compiles a crate again when this is missing: a deletion cut short
      // never leaves one that looks complete.
      rmSync(join(path, 'fingerprint'), { recursive: true, force: true });
      rmSync(path, { recursive: true, force: true });
      result.deleted += 1;
      result.bytes += bytes;
    } catch (error) {
      // A program in it is running, or a build is replacing it.
      result.errors.push(`${path}: ${error instanceof Error ? error.message : error}`);
    }
  }
  return result;
}

function main(args) {
  if (args.length > 1) {
    throw new Error('usage: prune-builds.mjs [<repository>]');
  }
  const cutoff = Date.now() - UNUSED_DAYS * 24 * 60 * 60 * 1000;
  console.log(`Deleting what no build has used since ${new Date(cutoff).toISOString()}`);
  for (const target of targetDirs(resolve(args[0] ?? ROOT))) {
    const { deleted, kept, bytes, errors } = pruneTarget(target, cutoff);
    console.log(`${target}: deleted ${deleted} (${(bytes / 1e9).toFixed(1)} GB), kept ${kept}`);
    for (const error of errors) {
      console.error(`  not deleted: ${error}`);
    }
  }
}

const invokedDirectly =
  process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1]);
if (invokedDirectly) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : error);
    process.exitCode = 1;
  }
}
