import { describe, expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { delimiter } from 'node:path';
import { hasShell, inRepo, shellFixture } from './shell-fixture.mjs';

const script = inRepo('packaging/linux/preremove.sh');
const { at, write, program, log } = shellFixture();

const STOP = 'systemctl stop antiwire-daemon.service';
const VERIFY = 'daemon --verify-stopped-dns';
const DISABLE = ['systemctl disable antiwire-daemon.service', 'systemctl daemon-reload'];

/**
 * Runs the script against a stub service manager and daemon. `daemon` is "missing", "broken"
 * (it does not start), "recovered" or "blocked" (DNS was not restored).
 */
function run(args, { daemon = 'recovered', stopFails = false, env = {} } = {}) {
  mkdirSync(at('booted'));
  const asked = (name) => `echo "${name}" >> "${at('log')}"`;
  program('bin/systemctl', `${asked('systemctl $*')}\n[ "$1" != stop ] || exit ${+stopFails}`);
  if (daemon !== 'missing') {
    const verify = `[ "$1" != --help ] || exit 0\n${asked('daemon $1')}\nexit ${+(daemon === 'blocked')}`;
    program('daemon', daemon === 'broken' ? 'exit 126' : verify);
  }
  const local = script
    .replaceAll('/usr/bin/antiwire-daemon', at('daemon'))
    .replaceAll('/run/systemd/system', at('booted'));
  write('preremove.sh', local);
  const { ANTIWIRE_UPDATE_HELPER: _, ...inherited } = process.env;
  const path = `${at('bin')}${delimiter}${process.env.PATH}`;
  const { status } = spawnSync('sh', [at('preremove.sh'), ...args], {
    env: { ...inherited, PATH: path, ...env },
  });
  return { passed: status === 0, log: log() };
}

test('the updater and the script agree on how it says that it runs', () => {
  const updater = inRepo('src/antiwire-rs/crates/antiwire-update/src/package_install.rs');
  const [, name] = updater.match(/const UPDATER_ENV: [^=]+= \("([A-Z_]+)", "1"\);/u);
  expect(script).toContain(`"\${${name}:-}"`);
});

const UPGRADE = ['upgrade', '0.3.0'];
const FAILED = ['failed-upgrade', '0.2.0'];
const blocked = { daemon: 'blocked' };
const env = { ANTIWIRE_UPDATE_HELPER: '1' };

describe.skipIf(!hasShell('sh'))('preremove.sh', () => {
  for (const [label, args, options, passed, steps] of [
    ['removal checks the host first', ['remove'], {}, true, [STOP, VERIFY, ...DISABLE]],
    ['so does deconfiguring', ['deconfigure'], {}, true, [STOP, VERIFY, ...DISABLE]],
    ['and erasing the rpm', ['0'], {}, true, [STOP, VERIFY, ...DISABLE]],
    ['and uninstall.sh, without an argument', [], {}, true, [STOP, VERIFY, ...DISABLE]],
    ['removal is refused while DNS is not restored', ['remove'], blocked, false, [STOP, VERIFY]],
    ['an upgrade a user runs checks the host', UPGRADE, {}, true, [STOP, VERIFY]],
    ['one the updater runs does not check again', UPGRADE, { ...blocked, env }, true, [STOP]],
    ['a failed upgrade still checks the host', FAILED, blocked, false, [STOP, VERIFY]],
    ['and goes on when that passes', FAILED, { stopFails: true }, true, [STOP, VERIFY]],
    ['one the updater runs goes on', FAILED, { ...blocked, stopFails: true, env }, true, [STOP]],
    ['an rpm upgrade leaves the restarted service alone', ['1'], {}, true, []],
    ...['missing', 'broken'].flatMap((daemon) => [
      [`a ${daemon} daemon can be removed`, ['remove'], { daemon }, true, [STOP, ...DISABLE]],
      [`a ${daemon} daemon can be upgraded`, UPGRADE, { daemon }, true, [STOP]],
      [`also after a failure`, FAILED, { daemon, stopFails: true }, true, [STOP]],
    ]),
  ]) {
    test(label, () => {
      expect(run(args, options)).toEqual({ passed, log: steps });
    });
  }
});
