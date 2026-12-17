import { expect, test } from 'bun:test';
import { inRepo } from './shell-fixture.mjs';

const installer = inRepo('installer.iss').replaceAll('\r\n', '\n');
const daemon = 'src/antiwire-rs/crates/antiwire-daemon/src';

/** The body of a Pascal routine in the installer. */
const routine = (name) =>
  installer.match(new RegExp(`^(?:procedure|function) ${name}\\b([\\s\\S]*?)^end;`, 'mu'))[1];

test('no line of code starts like a preprocessor directive', () => {
  expect(installer.match(/^\s*#(?!define|if|ifdef|ifndef|elif|else|endif|error).*$/gmu)).toBeNull();
});

test('the installer puts the daemon where the updater runs and stages it', () => {
  const daemons = [...installer.matchAll(/^Source: .*\{#DaemonExe\}"; DestDir: "([^"]+)"/gmu)];
  expect(daemons.map(([, dir]) => dir)).toEqual(['{app}\\versions\\{#AppVersion}\\daemon', '{app}']);
  expect(routine('LiveDaemon')).toContain("'{app}\\{#DaemonExe}'");
  expect(routine('RegisterDaemonService')).toContain("ImagePath := '\\\"' + LiveDaemon + '\\\"'");
});

test('the daemon knows every option the installer uses', () => {
  const cli = inRepo(`${daemon}/cli.rs`);
  const used = new Set([...installer.matchAll(/' ?--([a-z-]+)/gu)].map(([, option]) => option));
  expect([...used].sort()).toEqual(['data-dir', 'prepare-install', 'replace-interrupted-update']);
  for (const option of used) expect(cli).toContain(`pub(crate) ${option.replaceAll('-', '_')}:`);
});

test('the installer knows the exit codes of the daemon and its mutex', () => {
  const refusals = inRepo(`${daemon}/prepare_install.rs`);
  for (const [name, refusal] of [
    ['UPDATE_RUNNING', 'HelperBusy'],
    ['UPDATE_INTERRUPTED', 'Interrupted'],
    ['NOT_STOPPED', 'NotStopped'],
    ['DNS_NOT_RESTORED', 'DnsNotRestored'],
    ['BACKUP_NOT_KEPT', 'BackupNotKept'],
  ]) {
    const [, code] = refusals.match(new RegExp(`^    ${refusal} = (\\d+),`, 'mu'));
    expect(installer).toMatch(new RegExp(`^  ${name} += ${code};`, 'mu'));
  }
  const helper = inRepo(`${daemon}/update_helper.rs`);
  const [, name] = helper.match(/#\[cfg\(windows\)\]\s+const LOCK_NAME: &str = ("[^"]+");/u);
  expect(installer).toContain(`#define UpdateMutex "${JSON.parse(name)}"`);
});

test('an install that fails puts the previous daemon back before it starts it', () => {
  const restore = routine('RestoreDaemonService');
  const putBack = restore.indexOf("RenameFile(LiveDaemon + '.old', LiveDaemon)");
  expect(putBack).toBeGreaterThan(-1);
  expect(putBack).toBeLessThan(restore.indexOf("Sc('start"));
  // Past this point the new daemon runs, so nothing may bring the old one back.
  const install = routine('CurStepChanged');
  expect(install.indexOf('LiveDaemonAside := False')).toBeLessThan(install.indexOf("Sc('start"));
});

test('the running client is closed once nothing can stop the install or uninstall', () => {
  const install = routine('PrepareToInstall');
  expect(install).toMatch(/0:\s+begin[^}]*\}\s+CloseClients;\s+Exit;/u);
  const uninstall = routine('CurUninstallStepChanged');
  expect(uninstall.indexOf('Abort;')).toBeLessThan(uninstall.indexOf('CloseClients;'));
});

test('the installer offers to open the client, never elevated', () => {
  const [, run] = installer.match(/^\[Run\]([\s\S]*?)^\[/mu);
  expect(run).toContain('Filename: "{app}\\current\\ui\\{#ClientExe}"');
  const [, flags] = run.match(/Flags: ([^;\n]+)/u);
  expect(flags.split(' ').sort()).toEqual([
    'nowait',
    'postinstall',
    'runasoriginaluser',
    'skipifsilent',
  ]);
});

test('uninstalling removes what updates leave beside the daemon', () => {
  const [, removed] = installer.match(/^\[UninstallDelete\]([\s\S]*?)^\[/mu);
  for (const name of ['{#DaemonExe}.new', '{#DaemonExe}.old', 'antiwire-reaper.exe', 'versions']) {
    expect(removed).toContain(`Name: "{app}\\${name}"`);
  }
});
