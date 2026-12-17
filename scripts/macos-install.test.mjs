import { describe, expect, setDefaultTimeout, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { mkdirSync, rmSync } from 'node:fs';
import { hasShell, inRepo, shellFixture } from './shell-fixture.mjs';

// Each run starts dozens of processes, which is slow on Windows.
setDefaultTimeout(60_000);

const { at, exists, read, write, program, log: readLog } = shellFixture();
const hasBash = hasShell('bash');

const APP = 'Applications/Antiwire.app';
const PLIST = 'LaunchDaemons/com.antiwire.daemon.plist';
const STATE = 'data/install-state.json';
const LIVE = 'libexec/antiwire/antiwire-daemon';
const VERSIONS = 'libexec/antiwire/versions';
const DAEMON = `${VERSIONS}/0.3.0/daemon/antiwire-daemon`;
const OLD_DAEMON = `${VERSIONS}/0.2.0/daemon/antiwire-daemon`;

/** Runs a script of the package, its paths moved into `dir`, with the stubs in `bin` first. */
function runScript(name, args = []) {
  write(
    `package/${name}`,
    inRepo(`packaging/macos/${name}`)
      .replaceAll(/\/usr\/(?:bin|libexec)\/(plutil|PlistBuddy)/gu, '$1')
      .replaceAll('/usr/local/libexec', at('libexec'))
      .replaceAll('/Library/LaunchDaemons', at('LaunchDaemons'))
      .replaceAll('/Applications/Antiwire.app"', `${at(APP)}"`)
      .replaceAll('rm -rf /Applications/Antiwire.app', `rm -rf "${at(APP)}"`)
      .replaceAll('/var/lib/antiwire', at('data'))
      .replace('BOOTSTRAP_RETRY_SECONDS=10', 'BOOTSTRAP_RETRY_SECONDS=2'),
  );
  program('bin/sudo', 'exec "$@"');
  // PATH is set inside bash: Git for Windows' bin/bash.exe puts its own tools, chown and mv
  // among them, before the PATH it is given.
  const withStubs = 'PATH="$(cd "$1" && pwd):$PATH"; shift; exec bash "$@"';
  const { status, stderr } = spawnSync(
    'bash',
    ['-c', withStubs, 'bash', at('bin'), at(`package/${name}`), ...args],
    { env: { ...process.env, SUDO_USER: 'someone' }, encoding: 'utf8' },
  );
  return { status, stderr, log: readLog() };
}

/** Version 0.2.0, installed and with its daemon loaded. */
function installed() {
  write(LIVE, 'daemon 0.2.0');
  write(`${APP}/version`, '0.2.0');
  write(PLIST, 'old job');
  write(STATE, '{"current":"0.2.0"}');
  write('loaded', '');
}

const DOMAIN_ERROR = ['Bootstrap failed: 125: Domain error'];

/**
 * Runs the installer for 0.3.0 against stubs of the macOS tools. `bootstrap` holds what each
 * `launchctl bootstrap` prints as its error, in order; after the last one it succeeds. The
 * daemon's `--prepare-install` exits with `prepare`, and stops the old daemon unless that says
 * it did not. `failMove` is the path whose move fails.
 */
function run({ args, bootstrap = [], prepare = 0, failMove = '', failCopy = false } = {}) {
  write('package/Antiwire.app/version', '0.3.0');
  write('package/Daemon/com.antiwire.daemon.plist', 'template');
  write('bootstrap-errors', bootstrap.map((line) => `${line}\n`).join(''));
  const stops = prepare === 0 || prepare === 6;
  program(
    'package/Daemon/antiwire-daemon',
    `echo "prepare $*" >> "${at('log')}"\n${stops ? `rm -f "${at('loaded')}"` : ''}\nexit ${prepare}`,
  );
  for (const name of ['chown', 'dscl', 'dseditgroup', 'sleep']) program(`bin/${name}`, '');
  program('bin/ditto', failCopy ? 'mkdir "$2"; exit 1' : 'cp -R "$1" "$2"');
  program('bin/plutil', 'echo "$4" > "$5"');
  program('bin/PlistBuddy', 'echo 0.3.0');
  program('bin/mv', `[ "$1" != "${failMove}" ] || exit 1\nexec /bin/mv "$@"`);
  program(
    'bin/launchctl',
    `case "$1" in
  print) [ -e "${at('loaded')}" ] ;;
  bootstrap)
    echo "bootstrap $(cat "$3")" >> "${at('log')}"
    error="$(head -n 1 "${at('bootstrap-errors')}")"
    if [ -n "$error" ]; then
      sed -i.bak 1d "${at('bootstrap-errors')}"
      echo "$error" >&2
      exit 5
    fi
    touch "${at('loaded')}" ;;
esac`,
  );
  mkdirSync(at('LaunchDaemons'), { recursive: true });
  return runScript('install.sh', args);
}

const prepared = (option = '') => `prepare --prepare-install ${option}--data-dir ${at('data')}`;
const newJob = () => `["${at(LIVE)}","--data-dir","${at('data')}"]`;

function expectNoLeftovers() {
  for (const path of [APP, DAEMON, LIVE, PLIST, STATE]) {
    for (const suffix of ['.new', '.old', '.installing']) {
      expect(exists(`${path}${suffix}`)).toBe(false);
    }
  }
}

function expectNewVersion() {
  expect(read(`${APP}/version`)).toBe('0.3.0');
  for (const path of [DAEMON, LIVE]) expect(read(path)).toBe(read('package/Daemon/antiwire-daemon'));
  expect(read(PLIST)).toBe(newJob());
  expect(JSON.parse(read(STATE))).toEqual({ current: '0.3.0', pending: null, last_error: null });
  expectNoLeftovers();
}

function expectOldVersion() {
  expect(read(LIVE)).toBe('daemon 0.2.0');
  expect(read(`${APP}/version`)).toBe('0.2.0');
  expect(read(PLIST)).toBe('old job');
  expect(read(STATE)).toContain('0.2.0');
  expect(exists('loaded')).toBe(true);
  expectNoLeftovers();
}

test('the updater and the installer agree on the job, the options and the exit codes', () => {
  const scripts = ['install.sh', 'uninstall.sh'].map((name) => inRepo(`packaging/macos/${name}`));
  const crates = 'src/antiwire-rs/crates';
  const launchd = inRepo(`${crates}/antiwire-update/src/service_control/launchd.rs`);
  const [, plist] = launchd.match(/const PLIST: &str = "([^"]+)";/u);
  const [, label] = launchd.match(/const LABEL: &str = "([^"]+)";/u);
  expect(plist).toBe(`/Library/LaunchDaemons/${label}.plist`);
  for (const script of scripts) expect(script).toContain(`LABEL="${label}"`);
  const cli = inRepo(`${crates}/antiwire-daemon/src/cli.rs`);
  for (const option of ['prepare-install', 'replace-interrupted-update']) {
    for (const script of scripts) expect(script).toContain(`--${option}`);
    expect(cli).toContain(`pub(crate) ${option.replaceAll('-', '_')}: bool`);
  }
  const refusals = inRepo(`${crates}/antiwire-daemon/src/prepare_install.rs`);
  for (const refusal of ['HelperBusy = 3', 'Interrupted = 4', 'DnsNotRestored = 6', 'BackupNotKept = 7']) {
    expect(refusals).toContain(refusal);
  }
});

describe.skipIf(!hasBash)('uninstall.sh', () => {
  const REMOVED = ['libexec/antiwire', APP, PLIST, STATE, 'data/updates'];
  const asks = (path) =>
    `${path} --prepare-install --replace-interrupted-update --data-dir ${at('data')}`;

  /**
   * Uninstalls an install that has `daemons` and a loaded job naming `job`, if any. Each daemon's
   * `--prepare-install` exits with `prepare`, and its `--verify-stopped-dns` with `verify`.
   */
  function uninstall({ daemons = [LIVE], job = LIVE, prepare = 0, verify = 0 } = {}) {
    program('bin/launchctl', `[ "$1" = print ] || echo "launchctl $1" >> "${at('log')}"`);
    program('bin/plutil', `echo "${job && at(job)}"`);
    for (const path of daemons) {
      program(
        path,
        `echo "${path} $*" >> "${at('log')}"
[ "$1" = --prepare-install ] && exit ${prepare}
exit ${verify}`,
      );
    }
    for (const path of [`${APP}/version`, STATE, 'data/updates/file', 'data/antiwire.libsql']) {
      write(path, 'installed');
    }
    if (job) write(PLIST, 'job');
    const result = runScript('uninstall.sh');
    const left = REMOVED.filter(exists);
    if (result.status === 0) expect(left).toEqual([]);
    else expect(left).toEqual(job ? REMOVED : REMOVED.filter((path) => path !== PLIST));
    expect(exists('data/antiwire.libsql')).toBe(true);
    return result;
  }

  for (const [label, daemons, job, asked] of [
    ['asks the daemon the job names', [LIVE, OLD_DAEMON], OLD_DAEMON, OLD_DAEMON],
    ['asks the daemon at the fixed path when the job is gone', [LIVE, OLD_DAEMON], null, LIVE],
    ['asks it when the one the job names is gone', [LIVE], OLD_DAEMON, LIVE],
    ['stops when nothing says which version ran', [OLD_DAEMON], null, null],
  ]) {
    test(label, () => {
      const { status, log } = uninstall({ daemons, job });
      expect(status).toBe(asked ? 0 : 1);
      expect(log).toEqual(asked ? [asks(asked)] : []);
    });
  }

  test('only stops the job when no daemon is left', () => {
    write('libexec/antiwire/file', '');
    const { status, log } = uninstall({ daemons: [], job: null });
    expect(status).toBe(0);
    expect(log).toEqual(['launchctl bootout']);
  });

  for (const [label, prepare, message] of [
    ['a running update helper', 3, 'installing an update'],
    ['a daemon that does not stop', 5, 'did not stop'],
    ['DNS that is not restored', 6, 'DNS'],
    ['a backup that cannot be kept', 7, 'db-recovery'],
    ['a daemon that cannot run', 126, 'did not stop'],
  ]) {
    test(`${label} refuses the uninstall`, () => {
      const { status, stderr, log } = uninstall({ prepare });
      expect(status).toBe(1);
      expect(stderr).toContain(message);
      expect(log).toEqual([asks(LIVE)]);
    });
  }

  for (const verify of [0, 1]) {
    test(`a daemon too old to prepare is stopped and its DNS checked, with ${verify}`, () => {
      const { status, log } = uninstall({ prepare: 2, verify });
      expect(status).toBe(verify);
      const verified = `${LIVE} --verify-stopped-dns --data-dir ${at('data')}`;
      expect(log).toEqual([asks(LIVE), 'launchctl bootout', verified]);
    });
  }
});

describe.skipIf(!hasBash)('install.sh', () => {
  test('a first install loads the job', () => {
    const { status, log } = run();
    expect(status).toBe(0);
    expect(log).toEqual([prepared(), `bootstrap ${newJob()}`]);
    expectNewVersion();
  });

  test('an upgrade retries loading the job while launchd removes the old one', () => {
    installed();
    const busy = ['5: Input/output error', '37: Operation already in progress'];
    const { status, log } = run({ bootstrap: busy.map((error) => `Bootstrap failed: ${error}`) });
    expect(status).toBe(0);
    expect(log).toEqual([prepared(), ...Array(3).fill(`bootstrap ${newJob()}`)]);
    expectNewVersion();
  });

  test('any other load error puts the installed version back at once', () => {
    installed();
    write(DAEMON, 'an earlier build');
    const { status, stderr, log } = run({ bootstrap: DOMAIN_ERROR });
    expect(status).not.toBe(0);
    expect(stderr).toContain('125');
    expect(log).toEqual([prepared(), `bootstrap ${newJob()}`, 'bootstrap old job']);
    expect(read(DAEMON)).toBe('an earlier build');
    expectOldVersion();
  });

  test('a first install that does not load leaves nothing installed', () => {
    const { status, log } = run({ bootstrap: DOMAIN_ERROR });
    expect(status).not.toBe(0);
    expect(log).toEqual([prepared(), `bootstrap ${newJob()}`]);
    for (const path of [APP, DAEMON, LIVE, PLIST, STATE]) expect(exists(path)).toBe(false);
    expectNoLeftovers();
  });

  // First the move of what is there, then that of what takes its place.
  for (const path of [APP, DAEMON, LIVE, PLIST, STATE].flatMap((path) => [
    ...(path === DAEMON ? [] : [path]),
    `${path}.installing`,
  ])) {
    test(`a failed move of ${path} puts the installed version back`, () => {
      installed();
      const { status, log } = run({ failMove: at(path) });
      expect(status).not.toBe(0);
      expect(log.at(-1)).toBe('bootstrap old job');
      expectOldVersion();
    });
  }

  for (const [path, marker] of [
    [LIVE, ''],
    [APP, '/version'],
  ]) {
    test(`${path}, left aside by an update cut short, comes back first`, () => {
      installed();
      write(`${path}.old${marker}`, read(`${path}${marker}`));
      rmSync(at(path), { recursive: true });
      expect(run({ failMove: `${at(path)}.installing` }).status).not.toBe(0);
      expectOldVersion();
    });
  }

  test('an install from before the fixed path moves to it, and back when it fails', () => {
    installed();
    write(OLD_DAEMON, 'daemon 0.2.0');
    rmSync(at(LIVE));
    expect(run({ bootstrap: DOMAIN_ERROR }).status).not.toBe(0);
    expect(read(PLIST)).toBe('old job');
    expect(read(OLD_DAEMON)).toBe('daemon 0.2.0');
    expect(exists(LIVE)).toBe(false);
    expectNoLeftovers();

    expect(run().status).toBe(0);
    expectNewVersion();
  });

  test('a copy that fails changes nothing', () => {
    installed();
    const { status, log } = run({ failCopy: true });
    expect(status).not.toBe(0);
    expect(log).toEqual([]);
    expectOldVersion();
  });

  for (const [label, prepare, message] of [
    ['a running update helper', 3, 'installing an update'],
    ['an interrupted update', 4, '--replace-interrupted-update'],
    ['a daemon that does not stop', 5, 'did not stop'],
    ['a backup that cannot be kept', 7, 'db-recovery'],
    ['a daemon that cannot run', 126, 'did not stop'],
  ]) {
    test(`${label} refuses the install and leaves what an update staged`, () => {
      installed();
      const staged = [`${APP}.new/version`, `${APP}.old/version`, `${PLIST}.new`];
      for (const path of staged) write(path, 'of the helper');
      const { status, stderr, log } = run({ prepare });
      expect(status).toBe(1);
      expect(stderr).toContain(message);
      expect(log).toEqual([prepared()]);
      for (const path of staged) {
        expect(read(path)).toBe('of the helper');
        rmSync(at(path.replace('/version', '')), { recursive: true });
      }
      expectOldVersion();
    });
  }

  test('a refused install starts no daemon that an update stopped', () => {
    installed();
    rmSync(at('loaded'));
    expect(run({ prepare: 3 }).log).toEqual([prepared()]);
    expect(run({ prepare: 5 }).log.at(-1)).toBe('bootstrap old job');
  });

  test('DNS that is not confirmed as restored is left to the new daemon', () => {
    installed();
    const { status, stderr } = run({ prepare: 6 });
    expect(status).toBe(0);
    expect(stderr).toContain('DNS');
    expectNewVersion();
  });

  test('the option to replace an interrupted update reaches the daemon, and no other does', () => {
    const option = '--replace-interrupted-update';
    expect(run({ args: [option] }).log[0]).toBe(prepared(`${option} `));
    expectNewVersion();
    expect(run({ args: ['--force'] }).status).toBe(2);
  });
});
