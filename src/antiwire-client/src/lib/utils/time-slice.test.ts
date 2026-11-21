import { afterEach, beforeEach, describe, expect, it, spyOn, type Mock } from 'bun:test';
import { timeSlicer } from './time-slice';

describe('timeSlicer', () => {
  let now = 0;
  let clock: Mock<() => number>;

  beforeEach(() => {
    now = 0;
    clock = spyOn(performance, 'now').mockImplementation(() => now);
  });

  afterEach(() => {
    clock.mockRestore();
  });

  it('carries on within the budget and yields once it is spent', async () => {
    const pause = timeSlicer(10);
    now = 9;
    expect(pause()).toBeUndefined();
    now = 10;
    const yielded = pause();
    expect(yielded).toBeInstanceOf(Promise);
    await yielded;
    // The budget starts again when the work resumes.
    now = 19;
    expect(pause()).toBeUndefined();
  });
});
