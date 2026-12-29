import { describe, expect, it } from 'bun:test';
import { normalizeApplicationHistory } from './application-history';

describe('normalizeApplicationHistory', () => {
  it('reads a history as the main process sends it', () => {
    const history = {
      applicationName: 'app',
      applicationPath: 'C:\\new\\app.exe',
      firstSeen: 1,
      locations: [{ appPath: 'C:\\new\\app.exe', firstSeen: 1, lastSeen: 2 }],
      signatures: [
        {
          appPath: 'C:\\new\\app.exe',
          status: 'verified' as const,
          signer: 'Example Ltd',
          firstSeen: 3,
          lastSeen: 4,
        },
      ],
      signaturesSupported: true,
      sameName: [{ appId: 7, appPath: 'D:\\app.exe', firstSeen: 5 }],
    };
    expect(normalizeApplicationHistory(history)).toEqual(history);
  });

  it('never reads a status it does not know as a verified one', () => {
    const read = (status: unknown) =>
      normalizeApplicationHistory({ signatures: [{ appPath: 'a', status }] }).signatures[0]?.status;
    expect(read('unsigned')).toBe('unsigned');
    expect(read('notarized')).toBe('unknown');
    expect(read(undefined)).toBe('unknown');
  });

  it('gives an empty history for anything else, without claiming signatures were checked', () => {
    for (const raw of [null, undefined, 'text', { locations: 'x', sameName: [null, {}] }]) {
      expect(normalizeApplicationHistory(raw)).toEqual({
        applicationName: '',
        applicationPath: '',
        firstSeen: 0,
        locations: [],
        signatures: [],
        signaturesSupported: false,
        sameName: [],
      });
    }
  });
});
