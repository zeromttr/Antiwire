/** How often batched stream items are sent to the renderer. */
export const BATCH_INTERVAL_MS = 100;

export interface BatchedPumpOptions<M, T> {
  /** The stream to read; iteration ends when it ends or fails. */
  source: AsyncIterable<M>;
  /** Aborted when the task is replaced or stopped. */
  signal: AbortSignal;
  map: (message: M) => T;
  /** Sends one batch; returning `false` (no window to receive it) stops the pump. */
  emit: (batch: T[]) => boolean;
  /** Items held between ticks; the oldest are dropped beyond this. */
  maxPending: number;
  /** The stream ended normally. `flush` sends what is still pending. */
  onEnd?: (flush: () => void) => void;
  /** The stream failed (not called after `signal` was aborted). */
  onError?: (error: unknown) => void;
  intervalMs?: number;
}

/**
 * Forwards a server stream to the renderer, coalescing bursts into one IPC
 * event per tick. When the renderer cannot keep up the newest items win:
 * beyond `maxPending` the oldest pending item is dropped. Shared by the live
 * traffic and captured-packet streams.
 *
 * Messages wait unconverted in a ring of `maxPending` slots, so `map` runs only
 * on the ones still there when a batch goes out, and dropping one is O(1). The
 * tick is a one-shot timer the first pending message arms, so an idle stream
 * does not wake the process.
 */
export async function pumpBatched<M, T>(options: BatchedPumpOptions<M, T>): Promise<void> {
  const { source, signal, map, emit, maxPending } = options;
  const intervalMs = options.intervalMs ?? BATCH_INTERVAL_MS;
  const ring = new Array<M | undefined>(maxPending);
  /** Slot of the oldest pending message, and how many are pending. */
  let head = 0;
  let count = 0;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let stopped = false;
  /**
   * Settles when the pump stops itself. The read loop races each read against it:
   * `return()` on an iterator waits behind a `next()` already pending, so on an idle
   * stream it alone would leave the pump, and the call under it, open until the next
   * message. The caller cancels the call once the pump returns.
   */
  let wake: () => void = () => {};
  const woken = new Promise<null>((resolve) => {
    wake = () => resolve(null);
  });

  const stop = () => {
    stopped = true;
    wake();
  };
  const flush = () => {
    if (timer) clearTimeout(timer);
    timer = null;
    if (count === 0) return;
    const batch: T[] = [];
    try {
      for (let i = 0; i < count; i += 1) {
        const slot = (head + i) % maxPending;
        batch.push(map(ring[slot] as M));
        ring[slot] = undefined;
      }
    } catch (error) {
      // Runs from the timer, outside the read loop's catch.
      stop();
      if (!signal.aborted) options.onError?.(error);
      return;
    } finally {
      head = 0;
      count = 0;
    }
    if (!emit(batch)) stop();
  };
  const push = (message: M) => {
    if (count < maxPending) {
      ring[(head + count) % maxPending] = message;
      count += 1;
    } else {
      // Full: the newest message takes the oldest's slot.
      ring[head] = message;
      head = (head + 1) % maxPending;
    }
    timer ??= setTimeout(flush, intervalMs);
  };

  const iterator = source[Symbol.asyncIterator]();
  try {
    while (!stopped && !signal.aborted) {
      const read = iterator.next();
      // Abandoned when the pump stops first; its failure then has nowhere to go.
      read.catch(() => {});
      const next = await Promise.race([read, woken]);
      if (next === null) break;
      if (next.done) {
        if (!signal.aborted && !stopped) options.onEnd?.(flush);
        break;
      }
      push(next.value);
    }
  } catch (error) {
    if (!signal.aborted && !stopped) options.onError?.(error);
  } finally {
    if (timer) clearTimeout(timer);
    // Releases the source once its pending read, if any, settles.
    void Promise.resolve(iterator.return?.()).catch(() => {});
  }
}
