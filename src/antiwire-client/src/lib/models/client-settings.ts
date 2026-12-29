import { DEFAULT_FONT, DEFAULT_TEXT_SCALE, type TextScale } from '#shared/appearance.ts';
import { DEFAULT_ACCENT_ID, normalizeAccentId } from './accent-colors';
import { normalizeFontChoice, normalizeTextScale } from './fonts';
import { DEFAULT_LOCALE, normalizeLocale } from '#shared/locales.ts';
import { DEFAULT_THEME_PREFERENCE, normalizeThemePreference, type ThemePreference } from './theme';

export interface ClientSettings {
  accentColorId: string;
  theme: ThemePreference;
  onboardingDone: boolean;
  locale: string;
  /** `default`, `system`, or an installed font's family name (models/fonts.ts). */
  interfaceFont: string;
  monospaceFont: string;
  /** Percent; the window zooms by it. */
  textScale: TextScale;
}

type ClientSettingsInput = Partial<Omit<ClientSettings, 'theme' | 'textScale'>> & {
  theme?: string | null;
  textScale?: number;
};

export const DEFAULT_CLIENT_SETTINGS: ClientSettings = {
  accentColorId: DEFAULT_ACCENT_ID,
  theme: DEFAULT_THEME_PREFERENCE,
  onboardingDone: false,
  locale: DEFAULT_LOCALE,
  interfaceFont: DEFAULT_FONT,
  monospaceFont: DEFAULT_FONT,
  textScale: DEFAULT_TEXT_SCALE,
};

export function normalizeClientSettings(
  partial: ClientSettingsInput | null | undefined,
): ClientSettings {
  return {
    accentColorId: normalizeAccentId(
      partial?.accentColorId ?? DEFAULT_CLIENT_SETTINGS.accentColorId,
    ),
    theme: normalizeThemePreference(partial?.theme ?? DEFAULT_CLIENT_SETTINGS.theme),
    onboardingDone: partial?.onboardingDone ?? DEFAULT_CLIENT_SETTINGS.onboardingDone,
    locale: normalizeLocale(partial?.locale ?? DEFAULT_CLIENT_SETTINGS.locale),
    interfaceFont: normalizeFontChoice(partial?.interfaceFont),
    monospaceFont: normalizeFontChoice(partial?.monospaceFont),
    textScale: normalizeTextScale(partial?.textScale),
  };
}
