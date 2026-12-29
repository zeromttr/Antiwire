import { api } from '#lib/api/daemon.ts';
import { browserPreviewMode } from '#lib/preview/runtime.ts';
import { Reactive } from '#lib/state/reactive.ts';
import { isNative } from '#lib/utils/index.ts';

const FIRST_RETRY_MS = 5_000;
const LONGEST_RETRY_MS = 60_000;

/** Whether the app reaches the daemon, and the attempts to get it back. */
export class ConnectionStore extends Reactive {
  #connected = false;
  #connecting = false;
  #nextReconnectAt: number | null = null;
  #error: string | null = null;
  #retryTimer: ReturnType<typeof setTimeout> | null = null;
  #retryMs = FIRST_RETRY_MS;
  #onOpen = new Set<() => void>();

  get connected(): boolean {
    return this.#connected;
  }

  get connecting(): boolean {
    return this.#connecting;
  }

  /** When the next automatic attempt starts, in epoch ms; null while none waits. */
  get nextReconnectAt(): number | null {
    return this.#nextReconnectAt;
  }

  /** Why the last attempt failed; null once one is under way or has worked. */
  get error(): string | null {
    return this.#error;
  }

  /**
   * Calls `callback` for each connection, starting with one that is already open. A store
   * loads its data here. Returns a function that stops the calls.
   */
  readonly onOpen = (callback: () => void): (() => void) => {
    this.#onOpen.add(callback);
    if (this.#connected) callback();
    return () => {
      this.#onOpen.delete(callback);
    };
  };

  readonly connect = async (): Promise<void> => {
    if ((!isNative() && !browserPreviewMode) || this.#connecting) return;
    // This attempt replaces the one that was waiting, whoever asked for it.
    this.#cancelRetry();
    this.#connecting = true;
    this.#error = null;
    this.changed();
    try {
      // A connect that returns without a connection has failed too, and is retried.
      if (!(await api.connectDaemon())) throw new Error('Daemon not connected');
    } catch (e) {
      this.#connecting = false;
      this.#connected = false;
      this.#error = e instanceof Error ? e.message : String(e);
      this.#scheduleRetry();
      return;
    }
    this.#connecting = false;
    this.#connected = true;
    this.#retryMs = FIRST_RETRY_MS;
    this.changed();
    for (const callback of this.#onOpen) callback();
  };

  /** The connection dropped (a failed poll, or the main process saying so): reconnect. */
  readonly lost = () => {
    if (!this.#connected) return;
    this.#connected = false;
    this.#scheduleRetry();
  };

  #cancelRetry() {
    if (this.#retryTimer) clearTimeout(this.#retryTimer);
    this.#retryTimer = null;
    this.#nextReconnectAt = null;
  }

  #scheduleRetry() {
    this.#cancelRetry();
    this.#retryTimer = setTimeout(() => {
      void this.connect();
      this.#retryMs = Math.min(this.#retryMs * 2, LONGEST_RETRY_MS);
    }, this.#retryMs);
    this.#nextReconnectAt = Date.now() + this.#retryMs;
    this.changed();
  }
}

export const connection = new ConnectionStore();
