import { accentForTheme, accentInkColor, accentPresetById } from '#lib/models/accent-colors.ts';
import { refreshDocumentProtocolColors } from '#lib/models/protocol-colors.ts';
import { DEFAULT_CLIENT_SETTINGS, type ClientSettings } from '#lib/models/client-settings.ts';
import {
  FONT_VARIABLE,
  fontFamilyValue,
  normalizeFontChoice,
  normalizeTextScale,
  type FontRole,
} from '#lib/models/fonts.ts';
import { normalizeLocale, type AppLocale } from '#lib/models/locales.ts';
import {
  applyThemeAppearance,
  normalizeThemePreference,
  onResolvedThemeChange,
  type ResolvedTheme,
} from '#lib/models/theme.ts';
import { persistThemeSnapshot } from '#lib/models/theme-snapshot.ts';
import { readClientSettings, writeClientSettings } from '#lib/api/client-settings.ts';
import { loadMessages } from '#lib/i18n/messages.ts';
import { getLocale, localStorageKey, setLocale } from '#lib/paraglide/runtime.js';
import { Reactive } from '#lib/state/reactive.ts';

/** Writes the accent's three variables; app.css derives the rest from them. */
function writeAccentVariables(accentColorId: string) {
  if (typeof document === 'undefined') return;
  const preset = accentPresetById(accentColorId);
  const root = document.documentElement.style;
  // app.css derives --acc / --acc-sub / --acc-fill from these per theme; an
  // inline --acc left by an older build would pin the dark-mode value.
  root.removeProperty('--acc');
  root.removeProperty('--acc-sub');
  root.setProperty('--acc-base', preset.color);
  root.setProperty('--acc-sub-base', preset.subColor);
  root.setProperty('--on-acc', accentInkColor(preset.color));
}

/** The accent and everything derived from it: the protocol colours and the boot snapshot. */
function applyAccentColor(accentColorId: string) {
  if (typeof document === 'undefined') return;
  writeAccentVariables(accentColorId);
  refreshDocumentProtocolColors();
  persistThemeSnapshot();
}

const FONT_SETTING: Record<FontRole, 'interfaceFont' | 'monospaceFont'> = {
  interface: 'interfaceFont',
  monospace: 'monospaceFont',
};

/** Sets each chosen font on <html>, or removes it so app.css's bundled font applies. */
function applyFonts(settings: ClientSettings) {
  if (typeof document === 'undefined') return;
  const root = document.documentElement.style;
  for (const role of ['interface', 'monospace'] as const) {
    const value = fontFamilyValue(role, settings[FONT_SETTING[role]]);
    if (value) root.setProperty(FONT_VARIABLE[role], value);
    else root.removeProperty(FONT_VARIABLE[role]);
  }
  // The boot script restores them before the next start paints (theme-snapshot.ts).
  persistThemeSnapshot();
}

function applyAppearance(settings: ClientSettings) {
  applyThemeAppearance({ theme: settings.theme });
}

function applyDocumentLocale(locale: AppLocale) {
  if (typeof document === 'undefined') return;
  document.documentElement.lang = locale;
}

/** Stores the locale where Paraglide reads it at start-up. False when it did not stick. */
function syncParaglideLocalStorage(locale: AppLocale): boolean {
  if (typeof localStorage === 'undefined') return false;
  try {
    localStorage.setItem(localStorageKey, locale);
    return localStorage.getItem(localStorageKey) === locale;
  } catch {
    // Storage is full or refused; the preference itself is in the settings file.
    return false;
  }
}

export type ChartColors = { download: string; upload: string };

/**
 * Client-only preferences. `state` is replaced, never mutated, whenever the
 * settings change, so `useSelector(client, (c) => c.state.theme)` and
 * `useSelector(client, (c) => c.state)` both compare by reference.
 */
export class ClientStore extends Reactive {
  #state: ClientSettings = { ...DEFAULT_CLIENT_SETTINGS };
  /** The first load; later callers share it. Cleared on failure so a later call retries. */
  #init: Promise<void> | null = null;
  #resolvedTheme: ResolvedTheme = 'dark';
  /** Accent shown while the custom color picker is being dragged; not yet saved. */
  #previewAccentId: string | null = null;
  #chartColors: { accentId: string; theme: ResolvedTheme; colors: ChartColors } | null = null;

  constructor() {
    super();
    onResolvedThemeChange((next) => {
      if (next === this.#resolvedTheme) return;
      this.#resolvedTheme = next;
      this.changed();
    });
  }

  get state(): ClientSettings {
    return this.#state;
  }

  get resolvedTheme(): ResolvedTheme {
    return this.#resolvedTheme;
  }

  /** Literal colors for canvas/SVG charts, which cannot resolve CSS variables. Stable until they change. */
  get chartColors(): ChartColors {
    const accentId = this.#previewAccentId ?? this.#state.accentColorId;
    const theme = this.#resolvedTheme;
    const cached = this.#chartColors;
    if (cached && cached.accentId === accentId && cached.theme === theme) return cached.colors;
    const preset = accentPresetById(accentId);
    const colors = {
      download: accentForTheme(preset.color, theme),
      upload: accentForTheme(preset.subColor, theme),
    };
    this.#chartColors = { accentId, theme, colors };
    return colors;
  }

  #setState(next: ClientSettings) {
    this.#state = next;
    this.changed();
  }

  /**
   * Loads the stored settings once. Every caller waits for the same load, so a
   * second caller (StrictMode re-running the start-up effect in dev) never
   * sees the defaults, and would otherwise reopen onboarding.
   */
  readonly init = (): Promise<void> => {
    this.#init ??= this.#load().catch((error: unknown) => {
      this.#init = null;
      throw error;
    });
    return this.#init;
  };

  async #load() {
    const settings = await readClientSettings();
    this.#setState(settings);
    const locale = normalizeLocale(settings.locale);
    applyDocumentLocale(locale);
    const rendered = getLocale();
    const stored = syncParaglideLocalStorage(locale);
    if (rendered !== locale) {
      // The first render used the locale Paraglide found in localStorage, which was not
      // the saved one. Strings already drawn are not drawn again when the catalog is
      // swapped, so the page starts over, now that Paraglide will find the saved locale.
      // Without that (storage refused the write) a reload would repeat forever: swap the
      // catalog in place and accept that drawn strings change as their pages re-render.
      if (stored && typeof window !== 'undefined') {
        window.location.reload();
        return;
      }
      setLocale(locale, { reload: false });
    }
    await loadMessages(locale);
    applyAccentColor(settings.accentColorId);
    applyFonts(settings);
    applyAppearance(settings);
  }

  readonly setAccentColor = async (accentColorId: string) => {
    this.#previewAccentId = null;
    const next = await writeClientSettings({ accentColorId });
    this.#setState(next);
    applyAccentColor(next.accentColorId);
  };

  /**
   * Shows an accent while the picker is dragged, once a frame. Only the accent itself
   * changes: the protocol colours (dozens of variables, read back with getComputedStyle)
   * and the boot snapshot (a localStorage write) wait for `setAccentColor`.
   */
  readonly previewAccentColor = (accentColorId: string) => {
    if (this.#previewAccentId !== accentColorId) {
      this.#previewAccentId = accentColorId;
      this.changed();
    }
    writeAccentVariables(accentColorId);
  };

  readonly setTheme = async (theme: string) => {
    const nextTheme = normalizeThemePreference(theme);
    if (nextTheme === this.#state.theme) {
      applyAppearance(this.#state);
      return;
    }
    const next = await writeClientSettings({ theme: nextTheme });
    this.#setState(next);
    applyAppearance(next);
  };

  /** Saves `choice` (`default`, `system`, or an installed font's name) for `role`. */
  readonly setFont = async (role: FontRole, choice: string) => {
    const font = normalizeFontChoice(choice);
    if (font === this.#state[FONT_SETTING[role]]) return;
    const next = await writeClientSettings({ [FONT_SETTING[role]]: font });
    this.#setState(next);
    applyFonts(next);
  };

  /** Saves the text size; the main process zooms the windows to it. */
  readonly setTextScale = async (percent: number) => {
    const textScale = normalizeTextScale(percent);
    if (textScale === this.#state.textScale) return;
    this.#setState(await writeClientSettings({ textScale }));
  };

  readonly setAppLocale = async (locale: string) => {
    const nextLocale = normalizeLocale(locale);
    if (nextLocale === normalizeLocale(this.#state.locale) && nextLocale === getLocale()) {
      return;
    }

    const next = await writeClientSettings({ locale: nextLocale });
    this.#setState(next);
    applyDocumentLocale(nextLocale);
    // Do not write PARAGLIDE_LOCALE before setLocale — that makes getLocale()
    // already return the new locale, so Paraglide skips its document reload and
    // the UI only updates after the next navigation remounts components.
    setLocale(nextLocale);
  };

  readonly completeOnboarding = async () => {
    const next = await writeClientSettings({ onboardingDone: true });
    this.#setState(next);
  };
}

export const client = new ClientStore();
