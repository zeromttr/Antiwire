import { api } from '#lib/api/daemon.ts';
import { drawableFonts, type InstalledFont } from '#lib/models/fonts.ts';
import { Reactive } from '#lib/state/reactive.ts';
import { isFontAvailable } from '#lib/utils/font-available.ts';
import { debugError } from '#lib/utils/index.ts';

/**
 * The installed fonts Settings offers. Loaded the first time a font picker
 * needs them and kept for the rest of the session; the main process keeps its
 * own scan for the whole run, so a reload of this window does not rescan.
 */
class SystemFontsStore extends Reactive {
  #fonts: InstalledFont[] | null = null;
  #failed = false;
  #loading: Promise<void> | null = null;

  /** Null until loaded. */
  get fonts(): InstalledFont[] | null {
    return this.#fonts;
  }

  /** The last load failed; `load` tries again. */
  get failed(): boolean {
    return this.#failed;
  }

  readonly load = (): Promise<void> => {
    this.#loading ??= this.#fetch();
    return this.#loading;
  };

  async #fetch() {
    try {
      // Checking each name against the renderer's fonts takes a moment for a few hundred
      // families, so it runs once here rather than in every render.
      this.#fonts = drawableFonts(await api.listSystemFonts(), isFontAvailable);
      this.#failed = false;
    } catch (error) {
      debugError('settings', 'system-fonts-load-failed', error);
      this.#failed = true;
      this.#loading = null;
    }
    this.changed();
  }
}

export const systemFonts = new SystemFontsStore();
