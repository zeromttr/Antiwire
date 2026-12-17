import { describe, expect, test } from 'bun:test';
import { relaunchClient, relaunchTarget, succeeds, type RelaunchApp } from './relaunch';

const ROOT = 'C:\\Program Files\\Antiwire';
const CURRENT = `${ROOT}\\current\\ui\\antiwire.exe`;
const MAC = '/Applications/Antiwire.app';
const LINUX = '/opt/Antiwire/antiwire';

/** A client at `execPath`, on a machine where only `installed` exists. */
function client(platform: NodeJS.Platform, execPath: string, installed: string) {
  const argv = [execPath, '--flag'];
  return { platform, execPath, argv, exists: (file: string) => file === installed };
}

const mac = client('darwin', `${MAC}/Contents/MacOS/antiwire`, MAC);
const linux = client('linux', LINUX, LINUX);

describe('relaunchTarget', () => {
  const viaCurrent = { execPath: CURRENT, args: ['--flag'] };
  test.each([
    ['the Windows client behind `current`', client('win32', CURRENT, CURRENT), viaCurrent],
    [
      'the Windows client behind `current`, not the version’s own',
      client('win32', `${ROOT}\\versions\\0.2.0\\ui\\antiwire.exe`, CURRENT),
      viaCurrent,
    ],
    ['nothing without `current`', client('win32', CURRENT, ''), null],
    ['nothing outside an install', client('win32', 'D:\\out\\ui\\antiwire.exe', CURRENT), null],
    ['a new macOS app', mac, { execPath: '/usr/bin/open', args: ['-n', '-a', MAC] }],
    ['nothing without the macOS app', { ...mac, exists: () => false }, null],
    ['the same Linux executable', linux, { execPath: LINUX, args: ['--flag'] }],
    ['nothing without the Linux executable', { ...linux, exists: () => false }, null],
  ])('starts %s', (_name, running, expected) => {
    expect(relaunchTarget(running)).toEqual(expected);
  });
});

describe('relaunchClient', () => {
  /** An `app` that records the order of the calls made on it. */
  function fakeApp(isPackaged = true) {
    const calls: string[] = [];
    const app: RelaunchApp = {
      isPackaged,
      relaunch: () => void calls.push('relaunch'),
      quit: () => void calls.push('quit'),
      releaseSingleInstanceLock: () => void calls.push('release'),
      requestSingleInstanceLock: () => calls.push('request') > 0,
    };
    return { app, calls };
  }

  test('gives up the instance lock, starts the new client, then quits', async () => {
    const { app, calls } = fakeApp();
    expect(await relaunchClient(app, linux)).toEqual({ relaunched: true });
    await relaunchClient(app, mac, async () => calls.push('open') > 0);
    expect(calls).toEqual(['release', 'relaunch', 'quit', 'release', 'open', 'quit']);
  });

  test('leaves a development client alone', async () => {
    const { app, calls } = fakeApp(false);
    expect(await relaunchClient(app, linux)).toEqual({ relaunched: false });
    expect(calls).toEqual([]);
  });

  test('takes the lock back and keeps running when the new client cannot be started', async () => {
    const { app, calls } = fakeApp();
    const relaunching = relaunchClient(app, mac, () => Promise.reject(new Error('no such file')));
    await expect(relaunching).rejects.toThrow('no such file');
    expect(calls).toEqual(['release', 'request']);
  });

  test('also when Electron or `open` reports a failure', async () => {
    const { app, calls } = fakeApp();
    // What Electron returns, against its own types.
    const refusing = { ...app, relaunch: (() => false) as unknown as RelaunchApp['relaunch'] };
    expect(await relaunchClient(refusing, linux)).toEqual({ relaunched: false });
    expect(await relaunchClient(app, mac, async () => false)).toEqual({ relaunched: false });
    expect(calls).toEqual(['release', 'request', 'release', 'request']);
  });

  test.each([
    ['process.exit(0)', true],
    ['process.exit(1)', false],
    ['process.kill(process.pid, "SIGKILL")', false],
  ])('a program that runs %s succeeded: %p', async (script, expected) => {
    expect(await succeeds({ execPath: process.execPath, args: ['-e', script] })).toBe(expected);
  });
});
