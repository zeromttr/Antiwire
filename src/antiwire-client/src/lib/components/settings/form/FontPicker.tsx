import { useState, type KeyboardEvent } from 'react';
import { DEFAULT_FONT, SYSTEM_FONT, isFontChoice } from '#shared/appearance.ts';
import { Dropdown } from '#lib/components/ui/Dropdown.tsx';
import { SettingsInput } from '#lib/components/ui/SettingsInput.tsx';
import { m } from '#lib/i18n/messages.ts';
import { isInstalledFontChoice, type FontRole } from '#lib/models/fonts.ts';
import { useSelector } from '#lib/state/reactive.ts';
import { client } from '#lib/stores/client.ts';
import { daemon } from '#lib/stores/daemon.ts';
import { isFontAvailable } from '#lib/utils/font-available.ts';
import { formatErrorMessage } from '#lib/utils/index.ts';
import { AppearanceField } from './AppearanceField.tsx';
import styles from './FontPicker.module.css';

/** The dropdown's value while a font name is shown; never saved. */
const INSTALLED = 'installed';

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

/** Picks the bundled font, the system font, or an installed font by name, for one role. */
export function FontPicker({ role }: { role: FontRole }) {
  const choice = useSelector(client, (c) =>
    role === 'interface' ? c.state.interfaceFont : c.state.monospaceFont,
  );
  const saved = isInstalledFontChoice(choice);
  // Choosing "another installed font" shows the name field before anything is saved.
  const [naming, setNaming] = useState(false);
  // What the field shows while being edited; null shows the saved name.
  const [draft, setDraft] = useState<string | null>(null);
  const name = draft ?? (saved ? choice : '');
  const trimmed = name.trim();
  const invalid = trimmed !== '' && !isFontChoice(trimmed);
  const missing = saved && draft === null && !isFontAvailable(choice);
  const id = `settings-font-${role}`;

  const pick = (value: string) => {
    setDraft(null);
    if (value === INSTALLED) {
      setNaming(true);
      return;
    }
    setNaming(false);
    return client.setFont(role, value);
  };

  const commit = () => {
    if (!trimmed || invalid || trimmed === choice) return;
    client.setFont(role, trimmed).then(
      () => {
        setDraft(null);
        setNaming(false);
      },
      (error: unknown) => reportSaveError(formatErrorMessage(error)),
    );
  };

  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Enter') commit();
  };

  return (
    <AppearanceField label={TEXT[role].label()} description={TEXT[role].description()}>
      <Dropdown
        options={[
          { value: DEFAULT_FONT, label: m.settings_font_default() },
          { value: SYSTEM_FONT, label: m.settings_font_system() },
          { value: INSTALLED, label: m.settings_font_installed() },
        ]}
        value={saved || naming ? INSTALLED : choice}
        onChange={pick}
        onError={reportSaveError}
        menuTitle={TEXT[role].label()}
        ariaLabel={TEXT[role].label()}
        id={id}
      />
      {(saved || naming) && (
        <div className={styles.name}>
          <SettingsInput
            value={name}
            onValueChange={(value) => setDraft(String(value ?? ''))}
            onBlur={commit}
            onKeyDown={onKeyDown}
            invalid={invalid}
            placeholder={m.settings_font_name_placeholder()}
            aria-label={m.settings_font_name_label()}
            aria-describedby={invalid || missing ? `${id}-hint` : undefined}
            maxLength={64}
            autoFocus={naming && !saved}
          />
          {(invalid || missing) && (
            <p id={`${id}-hint`} className={invalid ? styles.error : styles.hint}>
              {invalid ? m.settings_font_name_invalid() : m.settings_font_name_missing()}
            </p>
          )}
        </div>
      )}
    </AppearanceField>
  );
}

export default FontPicker;
