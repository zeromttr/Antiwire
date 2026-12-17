import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import type { App } from 'electron';

/** Where the macOS installer and the updater put the app; they replace it in place. */
const MAC_APP = '/Applications/Antiwire.app';

/** The Windows client, in its version's tree or behind the `current` link an update repoints. */
const WINDOWS_CLIENT = /^(.*)\\(?:current|versions\\[^\\]+)\\ui\\([^\\]+)$/i;

/** The running client, as far as finding its replacement needs it. */
const running = {
  platform: process.platform,
  execPath: process.execPath,
  argv: process.argv as readonly string[],
  exists: existsSync as (file: string) => boolean,
};
export type RunningClient = typeof running;

interface Program {
  execPath: string;
  args: string[];
}

/** What to start in place of `client`, or `null` when no installed client can be found. */
export function relaunchTarget(client: RunningClient): Program | null {
  if (client.platform === 'darwin') {
    // Launch Services starts the bundle now on disk.
    const args = ['-n', '-a', MAC_APP];
    return client.exists(MAC_APP) ? { execPath: '/usr/bin/open', args } : null;
  }
  let execPath = client.execPath;
  if (client.platform === 'win32') {
    const [, root, exe] = WINDOWS_CLIENT.exec(execPath) ?? [];
    if (!exe) return null;
    execPath = `${root}\\current\\ui\\${exe}`;
  }
  return client.exists(execPath) ? { execPath, args: client.argv.slice(1) } : null;
}

/**
 * Runs a program to its end, and returns whether it succeeded. `open` ends as soon as it has
 * handed the app to Launch Services, and only its exit code says whether that worked.
 */
export async function succeeds({ execPath, args }: Program): Promise<boolean> {
  const [code] = await once(spawn(execPath, args, { stdio: 'ignore' }), 'close');
  return code === 0;
}

/** The parts of Electron's `app` a relaunch uses. */
export type RelaunchApp = Pick<
  App,
  'isPackaged' | 'relaunch' | 'quit' | 'releaseSingleInstanceLock' | 'requestSingleInstanceLock'
>;

/**
 * Replaces this client with the installed one, through `app.quit` so the usual clean-up runs.
 * The single-instance lock goes first: the new client would otherwise find it held and only
 * focus this one. `relaunched` is false, and this client stays, when nothing was started.
 */
export async function relaunchClient(
  app: RelaunchApp,
  client: RunningClient = running,
  run = succeeds,
): Promise<{ relaunched: boolean }> {
  const target = app.isPackaged ? relaunchTarget(client) : null;
  if (!target) return { relaunched: false };
  let relaunched = false;
  app.releaseSingleInstanceLock();
  try {
    if (client.platform === 'darwin') relaunched = await run(target);
    // Electron returns false when it fails, although its types say `void`.
    else relaunched = (app.relaunch(target) as unknown) !== false;
  } finally {
    if (!relaunched) app.requestSingleInstanceLock();
  }
  if (relaunched) app.quit();
  return { relaunched };
}
