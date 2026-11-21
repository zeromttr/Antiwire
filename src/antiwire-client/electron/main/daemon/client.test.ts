import { describe, expect, it } from 'bun:test';
import { GrpcClient } from './client';

describe('GrpcClient.prepare', () => {
  it('loads the service once for concurrent callers, and again after a failure', async () => {
    let loads = 0;
    let fail = true;
    const client = new GrpcClient(
      async () => {
        loads += 1;
        if (fail) {
          fail = false;
          throw new Error('no proto');
        }
        return {};
      },
      { env: {}, platform: 'linux', homedir: '/home/me' },
    );

    await expect(client.prepare()).rejects.toThrow('no proto');
    await Promise.all([client.prepare(), client.prepare(), client.prepare()]);
    expect(loads).toBe(2);
  });
});
