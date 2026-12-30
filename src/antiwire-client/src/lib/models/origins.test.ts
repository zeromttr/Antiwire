import { beforeAll, describe, expect, it } from 'bun:test';
import { loadMessages } from '#lib/i18n/messages.ts';
import { connectionOrigin, normalizeOrigin, processChain } from './origins';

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
const origin = normalizeOrigin(RAW)!;

describe('normalizeOrigin', () => {
  it('reads what the main process sends', () => {
    expect(origin as unknown).toEqual(RAW);
  });

  it('has no script where a program ran none', () => {
    expect(normalizeOrigin({ ...RAW, script: null }) as unknown).toEqual({
      ...RAW,
      script: undefined,
    });
  });

  it('is absent when nothing was sent, and never trusts a status or kind it does not know', () => {
    expect(normalizeOrigin(null)).toBeUndefined();
    expect(normalizeOrigin(undefined)).toBeUndefined();
    const odd = normalizeOrigin({
      script: { name: 'a', kind: 'spell' },
      programSignatureStatus: 'fine',
      parents: [null, { name: 7 }],
    })!;
    expect(odd.script?.kind).toBe('file');
    expect(odd.programSignatureStatus).toBe('unknown');
    expect(odd.parents.map((parent) => parent.name)).toEqual(['', '']);
  });
});

describe('connectionOrigin', () => {
  it('leads with the script and says what it ran through', () => {
    expect(connectionOrigin('Bun', origin.script)).toEqual({ name: 'test.mjs', via: 'via Bun' });
  });

  it('says that code had no file', () => {
    const inline = { ...origin.script!, kind: 'inline' as const, name: '', path: '' };
    expect(connectionOrigin('Bun', inline).name).toBe('Inline bun code');
  });

  it('is the application alone when it ran no script', () => {
    expect(connectionOrigin('Firefox', undefined)).toEqual({ name: 'Firefox', via: '' });
  });
});

describe('processChain', () => {
  it('runs from the first process down to the application, each with its own signature', () => {
    const chain = processChain(origin, 'Bun', 'C:\\bun\\bun.exe');
    expect(chain.map(({ name, script: ran, signer }) => [name, ran, signer])).toEqual([
      ['explorer.exe', '', ''],
      ['pwsh.exe', 'build.ps1', 'Microsoft Corporation'],
      ['bun.exe', 'test.mjs', 'Oven'],
    ]);
  });

  it('ends with the application where that ran no script, by what it hosts if it does', () => {
    const plain = { ...origin, script: undefined };
    expect(processChain(plain, 'T3 Code', 'C:\\t3\\t3code.exe').at(-1)).toMatchObject({
      name: 't3code.exe',
      script: '',
    });
    const [name, path] = ['Dnscache (svchost.exe)', 'C:\\Windows\\svchost.exe::Dnscache'];
    expect(processChain(plain, name, path).at(-1)).toMatchObject({ name, path });
  });

  it('is the application alone when nothing is known of its parents', () => {
    const chain = processChain({ ...origin, parents: [] }, 'Bun', '');
    expect(chain.map((process) => process.name)).toEqual(['Bun']);
  });
});
