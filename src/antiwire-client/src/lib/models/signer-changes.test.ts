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
  block: 'installed',
  canBlock: true,
  neverBlock: true,
};

describe('normalizeSignerChanges', () => {
  it('reads changes as the main process sends them', () => {
    expect(normalizeSignerChanges([change])).toEqual([change]);
  });

  it('leaves out what is no change, and reads what it does not know as unknown', () => {
    expect(normalizeSignerChanges(null)).toEqual([]);
    const [read, ...others] = normalizeSignerChanges([{ id: 0 }, { id: 1, state: 'lost' }]);
    expect(others).toEqual([]);
    expect(read).toMatchObject({
      state: 'unknown',
      previousStatus: 'unknown',
      certain: false,
      block: 'none',
      canBlock: false,
    });
  });
});

describe('signerDecisions', () => {
  const unblocked = { block: 'none', canBlock: false } as const;

  it('lets only a verified signer be trusted, and only a program without one be accepted', () => {
    const offered = (foundStatus: SignerChange['foundStatus']) =>
      signerDecisions({ state: 'open', foundStatus, ...unblocked });
    expect(offered('verified')).toEqual(['trust_signer', 'acknowledge']);
    expect(offered('unsigned')).toEqual(['accept_unsigned', 'acknowledge']);
    expect(offered('ad_hoc')).toEqual(['accept_unsigned', 'acknowledge']);
    for (const bad of ['expired', 'invalid', 'untrusted', 'distrusted', 'unknown'] as const) {
      expect(offered(bad)).toEqual(['acknowledge']);
    }
  });

  it('offers what is left after a program was acknowledged, and nothing once accepted', () => {
    const offered = (state: SignerChange['state']) =>
      signerDecisions({ state, foundStatus: 'verified', ...unblocked });
    expect(offered('acknowledged')).toEqual(['trust_signer']);
    for (const state of ['accepted', 'past', 'unknown'] as const) {
      expect(offered(state)).toEqual([]);
    }
  });

  it('offers a block where there is none, and to keep one nobody has decided on', () => {
    const offered = (state: SignerChange['state'], block: SignerChange['block']) =>
      signerDecisions({ state, foundStatus: 'invalid', block, canBlock: true });
    expect(offered('open', 'none')).toEqual(['block', 'acknowledge']);
    expect(offered('open', 'installed')).toEqual(['block', 'acknowledge', 'remove_block']);
    expect(offered('acknowledged', 'none')).toEqual(['block']);
    expect(offered('acknowledged', 'installed')).toEqual(['remove_block']);
  });

  it('offers to remove a block whatever became of the change', () => {
    for (const state of ['accepted', 'past', 'unknown'] as const) {
      for (const block of ['installed', 'failed', 'inactive', 'unknown'] as const) {
        const change = { state, foundStatus: 'verified', block, canBlock: false } as const;
        expect(signerDecisions(change)).toEqual(['remove_block']);
      }
    }
  });
});
