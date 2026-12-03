import { api } from '#lib/api/daemon.ts';
import { drawableFonts, type InstalledFont } from '#lib/models/fonts.ts';
import { Reactive } from '#lib/state/reactive.ts';
import { isFontAvailable } from '#lib/utils/font-available.ts';
import { debugError } from '#lib/utils/index.ts';
import { timeSlicer } from '#lib/utils/time-slice.ts';

/** How long the font check runs before letting the window paint and take input. */
const FONT_CHECK_SLICE_MS = 12;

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
      // Checking a name loads its font: 0.3 s for this machine's 106 names, seconds for a
      // designer's thousand. It runs once, in slices, so the window keeps painting.
      this.#fonts = await drawableFonts(
        await api.listSystemFonts(),
        isFontAvailable,
        timeSlicer(FONT_CHECK_SLICE_MS),
      );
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
