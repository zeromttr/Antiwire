import { Reactive } from '#lib/state/reactive.ts';
import type { Toast } from '#lib/types/index.ts';

export const MAX_VISIBLE_TOASTS = 5;
export const TOAST_DURATION_MS = 4_000;

/** The short messages in the corner. Each leaves by itself, or when newer ones push it out. */
export class ToastStore extends Reactive {
  #shown: Toast[] = [];

  /** Oldest first. */
  get shown(): Toast[] {
    return this.#shown;
  }

  readonly add = (title: string, body: string, color: string) => {
    const toast: Toast = { id: crypto.randomUUID(), title, body, color };
    this.#shown = [...this.#shown, toast].slice(-MAX_VISIBLE_TOASTS);
    this.changed();
    setTimeout(() => this.dismiss(toast.id), TOAST_DURATION_MS);
  };

  /** Removes a toast; one that already left is nothing to do. */
  readonly dismiss = (id: string) => {
    if (!this.#shown.some((toast) => toast.id === id)) return;
    this.#shown = this.#shown.filter((toast) => toast.id !== id);
    this.changed();
  };
}

export const toasts = new ToastStore();
