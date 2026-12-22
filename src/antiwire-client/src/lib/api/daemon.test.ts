import { afterEach, describe, expect, it } from 'bun:test';
import { api, requireMutationSuccess, raceWithTimeout } from './daemon';

const globals = globalThis as { window?: unknown };

/** Makes the main process answer every command with `reply`. */
function answerWith(reply: unknown) {
  globals.window = {
    antiwire: { invoke: async () => reply, on: () => () => {}, platform: 'win32' },
  };
}

describe('getRulesState', () => {
  afterEach(() => {
    delete globals.window;
  });

  it('keeps the warning that saved rules are not enforced', async () => {
    const support = { applicationRules: false, enforcementWarning: 'Saved rules not enforced: 2' };
    answerWith({ rules: [], countryRules: [], support });
    expect((await api.getRulesState()).support).toEqual(support);
  });

  it('reports full support and no warning when the daemon says neither', async () => {
    answerWith({ rules: [], countryRules: [] });
    expect((await api.getRulesState()).support).toEqual({
      applicationRules: true,
      enforcementWarning: '',
    });
  });
});

describe('requireMutationSuccess', () => {
  it('allows successful daemon mutations', () => {
    expect(() => requireMutationSuccess(true, 'remove_rule')).not.toThrow();
  });

  it('rejects daemon mutations that resolve false', () => {
    expect(() => requireMutationSuccess(false, 'remove_rule')).toThrow(
      "Daemon rejected mutation 'remove_rule'",
    );
  });
});

describe('raceWithTimeout', () => {
  it('resolves when the pending promise wins', async () => {
    await expect(raceWithTimeout(Promise.resolve('ok'), 'cmd', 50)).resolves.toBe('ok');
  });

  it('rejects when the pending promise rejects', async () => {
    await expect(raceWithTimeout(Promise.reject(new Error('boom')), 'cmd', 50)).rejects.toThrow(
      'boom',
    );
  });

  it('times out without leaving a late rejection unhandled', async () => {
    let rejectPending!: (reason?: unknown) => void;
    const pending = new Promise<string>((_, reject) => {
      rejectPending = reject;
    });

    await expect(raceWithTimeout(pending, 'hang', 10)).rejects.toThrow(
      "IPC timeout: 'hang' failed to respond within 10ms",
    );

    rejectPending(new Error('late failure'));
    await new Promise((resolve) => setTimeout(resolve, 0));
  });

  it('passes through when timeoutMs is not positive', async () => {
    await expect(raceWithTimeout(Promise.resolve(7), 'cmd', 0)).resolves.toBe(7);
  });
});
