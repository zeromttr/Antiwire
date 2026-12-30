import { beforeAll, describe, expect, it } from 'bun:test';
import { loadMessages } from '#lib/i18n/messages.ts';
import { connectionOrigin, normalizeScriptRun, processChain } from './scripts';

beforeAll(async () => {
  await loadMessages('en');
});

const RAW = {
  script: { name: 'test.mjs', path: 'C:\\work\\test.mjs', runtime: 'bun', kind: 'file' },
  scriptSignatureStatus: 'unknown',
  scriptSigner: '',
  programSignatureStatus: 'verified',
  programSigner: 'Oven',
  parents: [
    {
      name: 'pwsh.exe',
      path: 'C:\\ps\\pwsh.exe',
      script: 'build.ps1',
      signatureStatus: 'verified',
      signer: 'Microsoft Corporation',
    },
    { name: 'explorer.exe', path: '', script: '', signatureStatus: 'unknown', signer: '' },
  ],
};
const run = normalizeScriptRun(RAW)!;

describe('normalizeScriptRun', () => {
  it('reads what the main process sends', () => {
    expect(run as unknown).toEqual(RAW);
  });

  it('is absent without a script, and never trusts a status or kind it does not know', () => {
    expect(normalizeScriptRun(null)).toBeUndefined();
    expect(normalizeScriptRun(undefined)).toBeUndefined();
    expect(normalizeScriptRun({ ...RAW, script: null })).toBeUndefined();
    const odd = normalizeScriptRun({
      script: { name: 'a', kind: 'spell' },
      programSignatureStatus: 'fine',
      parents: [null, { name: 7 }],
    })!;
    expect(odd.script.kind).toBe('file');
    expect(odd.programSignatureStatus).toBe('unknown');
    expect(odd.parents.map((parent) => parent.name)).toEqual(['', '']);
  });
});

describe('connectionOrigin', () => {
  it('leads with the script and says what it ran through', () => {
    expect(connectionOrigin('Bun', run.script)).toEqual({ name: 'test.mjs', via: 'via Bun' });
  });

  it('says that code had no file', () => {
    const inline = { ...run.script, kind: 'inline' as const, name: '', path: '' };
    expect(connectionOrigin('Bun', inline).name).toBe('Inline bun code');
  });

  it('is the application alone when it ran no script', () => {
    expect(connectionOrigin('Firefox', undefined)).toEqual({ name: 'Firefox', via: '' });
  });
});

describe('processChain', () => {
  it('runs from the first process down to the application, each with its own signature', () => {
    const chain = processChain(run, 'Bun', 'C:\\bun\\bun.exe');
    expect(chain.map(({ name, script: ran, signer }) => [name, ran, signer])).toEqual([
      ['explorer.exe', '', ''],
      ['pwsh.exe', 'build.ps1', 'Microsoft Corporation'],
      ['bun.exe', 'test.mjs', 'Oven'],
    ]);
  });

  it('is the application alone when nothing is known of its parents', () => {
    const chain = processChain({ ...run, parents: [] }, 'Bun', '');
    expect(chain.map((process) => process.name)).toEqual(['Bun']);
  });
});
