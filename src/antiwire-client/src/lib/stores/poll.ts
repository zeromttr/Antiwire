import { Epoch } from '#lib/state/epoch.ts';
import type { ConnectionStore } from './connection.ts';
import { windowActivity } from './window-activity.ts';

export interface PollOptions<T> {
  connection: ConnectionStore;
  read: () => Promise<T>;
  /** Takes the answer of the newest read. */
  apply: (answer: T) => void;
  /** Takes the error of the newest read. */
  failed: (error: unknown) => void;
  /** Milliseconds between an answer and the next read, asked anew each time. */
  pace: () => number;
}

/**
 * Repeats a read of the daemon for as long as somebody can see the result.
 *
 * It reads on every connection, and then at `pace`. A hidden window reads nothing: showing
 * it reads at once when a read is due, and otherwise waits out the rest of the pace.
 * Gaining or losing the focus applies the new pace the same way. Only the newest read
 * counts, so an answer from before a reconnect is never applied.
 */
export class Poll<T> {
  readonly #options: PollOptions<T>;
  readonly #reads = new Epoch();
  #stops: Array<() => void> = [];
  #timer: ReturnType<typeof setTimeout> | null = null;
  #reading = false;
  /** When the last read ended. Monotonic, so a change of the system clock moves nothing. */
  #readAt = 0;

  constructor(options: PollOptions<T>) {
    this.#options = options;
  }

  start(): void {
    const { connection } = this.#options;
    this.#stops = [
      connection.onOpen(() => void this.readNow()),
      connection.subscribe(this.#schedule),
      windowActivity.subscribe(this.#schedule),
    ];
  }

  stop(): void {
    for (const stop of this.#stops) stop();
    this.#stops = [];
    this.#reads.end();
    this.#reading = false;
    this.#cancelTimer();
  }

  /** Reads now, in place of any read under way, and waits a full pace after it. */
  readonly readNow = async (): Promise<void> => {
    const { read, apply, failed } = this.#options;
    this.#cancelTimer();
    const newest = this.#reads.begin();
    this.#reading = true;
    try {
      const answer = await read();
      if (!newest()) return;
      apply(answer);
    } catch (error) {
      if (!newest()) return;
      failed(error);
    }
    this.#reading = false;
    this.#readAt = performance.now();
    this.#schedule();
  };

  readonly #schedule = () => {
    this.#cancelTimer();
    const { connection, pace } = this.#options;
    if (this.#reading || !connection.connected || !windowActivity.visible) return;
    const wait = this.#readAt + pace() - performance.now();
    if (wait > 0) this.#timer = setTimeout(() => void this.readNow(), wait);
    else void this.readNow();
  };

  #cancelTimer() {
    if (this.#timer) clearTimeout(this.#timer);
    this.#timer = null;
  }
}
