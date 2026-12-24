import type { UpdateNotice } from '#shared/ipc';

/** What the user can do with a notification on screen. */
export interface NoticeHandlers {
  /** The user asked to see the release. */
  onOpen: () => void;
  /** The user put it away. Not called when the system did so by itself. */
  onDismiss: () => void;
}

/** What `UpdateNotification` needs from the app; a fake in tests. */
export interface UpdateNotificationHost {
  /** Puts `notice` on screen until the user acts on it, and returns what takes it down. */
  show(notice: UpdateNotice, handlers: NoticeHandlers): () => void;
  /** Brings the app up at the release. */
  open(): void;
  /** The release the user last acknowledged; empty when there is none. */
  acknowledged(): Promise<string>;
  acknowledge(version: string): Promise<void>;
}

/**
 * The one system notification about an available update. It stays until the user clicks or
 * closes it, which is remembered, so a release is announced again at the next start only
 * while nobody has acknowledged it.
 */
export class UpdateNotification {
  /** The notice asked for last, until it is cleared; its handlers only count while it is this. */
  #current: { version: string; close?: () => void } | null = null;

  constructor(private readonly host: UpdateNotificationHost) {}

  /** Announces `notice`, in place of one for another release. Does nothing for the same one. */
  async show(notice: UpdateNotice): Promise<void> {
    if (this.#current?.version === notice.version) return;
    this.clear();
    const current: { version: string; close?: () => void } = { version: notice.version };
    this.#current = current;
    const acknowledged = await this.host.acknowledged();
    // Another release, or none, may have been asked for meanwhile.
    if (acknowledged === notice.version || this.#current !== current) return;
    const acknowledge = () => {
      if (this.#current === current) void this.host.acknowledge(notice.version);
    };
    current.close = this.host.show(notice, {
      onOpen: () => {
        acknowledge();
        this.host.open();
      },
      onDismiss: acknowledge,
    });
  }

  /** Takes the notification down, without counting it as acknowledged. */
  clear(): void {
    const close = this.#current?.close;
    // First: closing it reports that it closed.
    this.#current = null;
    close?.();
  }
}
