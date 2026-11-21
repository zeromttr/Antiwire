import { useEffect } from 'react';
import { DEFAULT_FONT, SYSTEM_FONT } from '#shared/appearance.ts';
import { Dropdown, type DropdownOption } from '#lib/components/ui/Dropdown.tsx';
import { m } from '#lib/i18n/messages.ts';
import {
  fontFamilyValue,
  fontsForRole,
  isInstalledFontChoice,
  type FontRole,
} from '#lib/models/fonts.ts';
import { useSelector } from '#lib/state/reactive.ts';
import { client } from '#lib/stores/client.ts';
import { daemon } from '#lib/stores/daemon.ts';
import { systemFonts } from '#lib/stores/system-fonts.ts';
import { isFontAvailable } from '#lib/utils/font-available.ts';
import { AppearanceField } from './AppearanceField.tsx';
import styles from './FontPicker.module.css';

const TEXT: Record<FontRole, { label: () => string; description: () => string }> = {
  interface: {
    label: () => m.settings_font_interface_label(),
    description: () => m.settings_font_interface_desc(),
  },
  monospace: {
    label: () => m.settings_font_mono_label(),
    description: () => m.settings_font_mono_desc(),
  },
};

function reportSaveError(message: string) {
  daemon.addToast(m.settings_toast_save_failed_title(), message, 'var(--bad)');
}

/** An installed font's option, its name drawn in the font itself. */
function installedOption(role: FontRole, family: string): DropdownOption {
  return { value: family, label: family, font: fontFamilyValue(role, family) ?? undefined };
}

/**
 * Picks the bundled font, the system font, or an installed font for one role,
 * from a menu that lists every installed font (only the rows in view render).
 */
export function FontPicker({ role }: { role: FontRole }) {
  const choice = useSelector(client, (c) =>
    role === 'interface' ? c.state.interfaceFont : c.state.monospaceFont,
  );
  const fonts = useSelector(systemFonts, (store) => store.fonts);
  const failed = useSelector(systemFonts, (store) => store.failed);

  useEffect(() => {
    void systemFonts.load();
  }, []);

  const installed = fonts ? fontsForRole(fonts, role).map((font) => font.family) : [];
  // A saved font the list does not show (uninstalled since) still needs an option to display.
  if (isInstalledFontChoice(choice) && !installed.includes(choice)) installed.unshift(choice);
  const missing = isInstalledFontChoice(choice) && !isFontAvailable(choice);

  return (
    <AppearanceField label={TEXT[role].label()} description={TEXT[role].description()}>
      <Dropdown
        options={[
          { value: DEFAULT_FONT, label: m.settings_font_default() },
          { value: SYSTEM_FONT, label: m.settings_font_system() },
          ...installed.map((family) => installedOption(role, family)),
        ]}
        value={choice}
        onChange={(value) => client.setFont(role, value)}
        onError={reportSaveError}
        menuTitle={TEXT[role].label()}
        ariaLabel={TEXT[role].label()}
        id={`settings-font-${role}`}
      />
      {failed && <p className={styles.error}>{m.settings_font_list_failed()}</p>}
      {missing && <p className={styles.hint}>{m.settings_font_name_missing()}</p>}
    </AppearanceField>
  );
}

export default FontPicker;
