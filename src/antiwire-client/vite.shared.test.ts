import { describe, expect, it } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { projectDefines, projectVersion } from './vite.shared.ts';

const stated = (
  JSON.parse(readFileSync(path.join(import.meta.dir, 'package.json'), 'utf8')) as {
    version: string;
  }
).version;

describe('projectVersion', () => {
  it('is the version package.json states', () => {
    expect(projectVersion(import.meta.dir)).toBe(stated);
  });

  it('reaches the client as a build-time constant', () => {
    expect(projectDefines(import.meta.dir).__ANTIWIRE_VERSION__).toBe(JSON.stringify(stated));
  });

  it('refuses a package.json without a version', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'antiwire-version-'));
    try {
      writeFileSync(path.join(dir, 'package.json'), '{}');
      expect(() => projectVersion(dir)).toThrow('package.json has no version');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
