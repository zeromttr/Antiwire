import { describe, expect, it } from 'bun:test';
import { normalizeSignerChanges, signerDecisions, type SignerChange } from './signer-changes';

const change: SignerChange = {
  id: 3,
  revision: 2,
  state: 'open',
  appName: 'app.exe',
  appPath: 'C:\\app\\app.exe',
  previousStatus: 'verified',
  previousSigner: 'Example Ltd',
  previousAcceptedAt: 10,
  previousAcceptedByUser: true,
  foundStatus: 'unsigned',
  foundSigner: '',
  sha256: 'ab',
  certain: true,
  firstSeen: 20,
  lastSeen: 30,
  allowRulesHere: 1,
  allowRulesOfOthers: 2,
};

describe('normalizeSignerChanges', () => {
  it('reads changes as the main process sends them', () => {
    expect(normalizeSignerChanges([change])).toEqual([change]);
  });

  it('leaves out what is no change, and reads what it does not know as unknown', () => {
    expect(normalizeSignerChanges(null)).toEqual([]);
    const [read, ...others] = normalizeSignerChanges([{ id: 0 }, { id: 1, state: 'lost' }]);
    expect(others).toEqual([]);
    expect(read).toMatchObject({ state: 'unknown', previousStatus: 'unknown', certain: false });
  });
});

describe('signerDecisions', () => {
  it('lets only a verified signer be trusted, and only a program without one be accepted', () => {
    const offered = (foundStatus: SignerChange['foundStatus']) =>
      signerDecisions({ state: 'open', foundStatus });
    expect(offered('verified')).toEqual(['trust_signer', 'acknowledge']);
    expect(offered('unsigned')).toEqual(['accept_unsigned', 'acknowledge']);
    expect(offered('ad_hoc')).toEqual(['accept_unsigned', 'acknowledge']);
    for (const bad of ['expired', 'invalid', 'untrusted', 'distrusted', 'unknown'] as const) {
      expect(offered(bad)).toEqual(['acknowledge']);
    }
  });

  it('offers what is left after a program was acknowledged, and nothing once accepted', () => {
    expect(signerDecisions({ state: 'acknowledged', foundStatus: 'verified' })).toEqual([
      'trust_signer',
    ]);
    expect(signerDecisions({ state: 'accepted', foundStatus: 'verified' })).toEqual([]);
    expect(signerDecisions({ state: 'unknown', foundStatus: 'verified' })).toEqual([]);
  });
});
