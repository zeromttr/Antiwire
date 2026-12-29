import { describe, expect, it } from 'bun:test';
import { RECENT_BLOCKS_MAX_AGE_MS, blockedTarget, recentBlocksStale } from './recent-blocks';

describe('recent blocks', () => {
  it('names the host, or the address and port without one', () => {
    expect(
      blockedTarget({
        domain: 'ads.example.com',
        domainInferred: false,
        destinationIp: '192.0.2.1',
        port: 443,
      }),
    ).toBe('ads.example.com');
    expect(
      blockedTarget({ domain: '', domainInferred: false, destinationIp: '192.0.2.1', port: 443 }),
    ).toBe('192.0.2.1:443');
    expect(
      blockedTarget({ domain: '', domainInferred: false, destinationIp: '2001:db8::1', port: 53 }),
    ).toBe('[2001:db8::1]:53');
    expect(
      blockedTarget({ domain: '', domainInferred: false, destinationIp: '192.0.2.1', port: 0 }),
    ).toBe('192.0.2.1');
    expect(blockedTarget({ domain: '', domainInferred: false, destinationIp: '', port: 0 })).toBe(
      '',
    );
  });

  it('fetches again only after a new block or once the last fetch is old', () => {
    const last = { blockedCount: 3, at: 1_000 };
    expect(recentBlocksStale(null, 0, 0)).toBe(true);
    expect(recentBlocksStale(last, 3, 1_000 + RECENT_BLOCKS_MAX_AGE_MS - 1)).toBe(false);
    expect(recentBlocksStale(last, 4, 1_001)).toBe(true);
    expect(recentBlocksStale(last, 3, 1_000 + RECENT_BLOCKS_MAX_AGE_MS)).toBe(true);
  });
});
