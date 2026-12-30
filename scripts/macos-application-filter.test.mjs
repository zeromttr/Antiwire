import { describe, expect, setDefaultTimeout, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { hasShell, inRepo, shellFixture } from './shell-fixture.mjs';

// Each run starts dozens of processes, which is slow on Windows.
setDefaultTimeout(60_000);

const { at, exists, read, write, program, log } = shellFixture();

const HERE = 'packaging/macos/application-filter';
const PARTS = ['Application', 'Extension'];
const TEMPLATES = PARTS.flatMap((part) => [`${part}-Info.plist`, `${part}.entitlements`]);
const TEAM = 'ABCDE12345';
const APP = 'dist/Antiwire Application Filter.app/Contents';
const EXTENSION = `${APP}/Library/SystemExtensions/com.antiwire.application-filter.extension.systemextension/Contents`;

/** Runs the script in a copy of the repository, with stubs of the compiler and `codesign`. */
function build(team = TEAM) {
  for (const name of [...TEMPLATES, 'build.sh']) write(`${HERE}/${name}`, inRepo(`${HERE}/${name}`));
  const built = 'src/antiwire-rs/target/release/antiwire-application-filter';
  for (const name of [built, `${built}-extension`]) write(name, name);
  for (const name of ['app.profile', 'extension.profile']) write(name, name);
  program('bin/cargo', '');
  program('bin/codesign', `for last; do :; done; echo "$1 $last" >> "${at('log')}"`);
  const script = 'cd "$1"; shift; PATH="$PWD/bin:$PATH"; exec bash "$@"';
  const args = ['--version', '1.2.3-beta.4', '--team', team, '--identity', 'Somebody'];
  const files = ['--application-profile', 'app.profile', '--extension-profile', 'extension.profile'];
  return spawnSync(
    'bash',
    ['-c', script, 'bash', at('.'), `${HERE}/build.sh`, ...args, ...files, '--out', 'dist'],
    { encoding: 'utf8' },
  );
}

/** The value of `key` in a property list, when it is a string or in a list of one. */
const value = (plist, key) =>
  plist.match(new RegExp(`<key>${key}</key>\\s*(?:<array>\\s*)?<string>([^<]*)</string>`, 'u'))?.[1];

describe.skipIf(!hasShell('bash'))('the application filter', () => {
  test('is an application with the extension inside, each signed and with its profile', () => {
    const { status, stderr } = build();
    expect(stderr).toBe('');
    expect(status).toBe(0);
    for (const [contents, executable, profile] of [
      [APP, 'antiwire-application-filter', 'app.profile'],
      [EXTENSION, 'antiwire-application-filter-extension', 'extension.profile'],
    ]) {
      expect(read(`${contents}/embedded.provisionprofile`)).toBe(profile);
      const info = read(`${contents}/Info.plist`);
      expect(info).not.toContain('@');
      expect(value(info, 'CFBundleExecutable')).toBe(executable);
      expect(exists(`${contents}/MacOS/${executable}`)).toBe(true);
      expect(value(info, 'CFBundleShortVersionString')).toBe('1.2.3-beta.4');
      expect(value(info, 'CFBundleVersion')).toBe('1.2.3');
    }
    const bundle = (contents) => contents.replace(/\/Contents$/u, '');
    expect(log()).toEqual([
      `--force ${bundle(EXTENSION)}`,
      `--force ${bundle(APP)}`,
      `--verify ${bundle(APP)}`,
    ]);
  });

  test('is not built for something that is no team', () => {
    expect(build('x/g; s/a/b').status).toBe(2);
    expect(exists('dist')).toBe(false);
  });
});

/** macOS refuses the extension when one of these does not match another. */
test('the names of the application filter agree', () => {
  const [application, applicationRights, extension, extensionRights] = TEMPLATES.map((name) =>
    inRepo(`${HERE}/${name}`),
  );
  const crate = 'src/antiwire-rs/crates/antiwire-application-filter/src';
  const identifier = value(extension, 'CFBundleIdentifier');
  expect(inRepo(`${crate}/lib.rs`)).toContain(`EXTENSION_IDENTIFIER: &str = "${identifier}"`);
  expect(EXTENSION).toContain(`/${identifier}.systemextension/`);
  expect(identifier).toStartWith(`${value(application, 'CFBundleIdentifier')}.`);

  const provider = value(extension, 'com.apple.networkextension.filter-data');
  const source = inRepo(`${crate}/bin/antiwire-application-filter-extension.rs`);
  expect(source).toContain(`#[name = "${provider}"]`);

  const group = value(extensionRights, 'com.apple.security.application-groups');
  expect(value(applicationRights, 'com.apple.security.application-groups')).toBe(group);
  expect(value(extension, 'NEMachServiceName')).toStartWith(group);
  for (const [info, rights] of [
    [application, applicationRights],
    [extension, extensionRights],
  ]) {
    expect(value(rights, 'com.apple.application-identifier')).toBe(
      `@TEAM@.${value(info, 'CFBundleIdentifier')}`,
    );
  }
});
