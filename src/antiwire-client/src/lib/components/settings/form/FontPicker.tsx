import clsx from 'clsx';
import { Check } from 'lucide-react';
import { useEffect, useState } from 'react';
import { DEFAULT_FONT, SYSTEM_FONT, isFontChoice } from '#shared/appearance.ts';
import { Dropdown } from '#lib/components/ui/Dropdown.tsx';
import { SearchBox } from '#lib/components/ui/SearchBox.tsx';
import VirtualScrollList from '#lib/components/ui/VirtualScrollList.tsx';
import { m } from '#lib/i18n/messages.ts';
import {
  fontsForRole,
  isInstalledFontChoice,
  type FontRole,
  type InstalledFont,
} from '#lib/models/fonts.ts';
import { useSelector } from '#lib/state/reactive.ts';
import { client } from '#lib/stores/client.ts';
import { daemon } from '#lib/stores/daemon.ts';
import { systemFonts } from '#lib/stores/system-fonts.ts';
import { isFontAvailable } from '#lib/utils/font-available.ts';
import { formatErrorMessage } from '#lib/utils/index.ts';
import { AppearanceField } from './AppearanceField.tsx';
import styles from './FontPicker.module.css';

/** The dropdown's value while the installed-font list shows; never saved. */
const INSTALLED = 'installed';
const ROW_HEIGHT = 36;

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

function FontRow({
  font,
  selected,
  onChoose,
}: {
  font: InstalledFont;
  selected: boolean;
  onChoose: (family: string) => void;
}) {
  return (
    <button
      type="button"
      className={clsx(styles.row, selected && styles.selected)}
      aria-pressed={selected}
      onClick={() => onChoose(font.family)}
    >
      {/* Names come from the main process, which keeps only valid font choices (no quotes). */}
      <span className={styles.sample} style={{ fontFamily: `"${font.family}", var(--font-sans)` }}>
        {font.family}
      </span>
      {selected && <Check size={14} strokeWidth={2.2} aria-hidden="true" />}
    </button>
  );
}

/** Picks the bundled font, the system font, or an installed font, for one role. */
export function FontPicker({ role }: { role: FontRole }) {
  const choice = useSelector(client, (c) =>
    role === 'interface' ? c.state.interfaceFont : c.state.monospaceFont,
  );
  const fonts = useSelector(systemFonts, (store) => store.fonts);
  const failed = useSelector(systemFonts, (store) => store.failed);
  const saved = isInstalledFontChoice(choice);
  // Choosing "installed font" opens the list before anything is saved.
  const [browsing, setBrowsing] = useState(false);
  const [query, setQuery] = useState('');
  const open = saved || browsing;

  useEffect(() => {
    if (open) void systemFonts.load();
  }, [open]);

  const listed = fonts ? fontsForRole(fonts, role, query) : [];
  const typed = query.trim();
  const typedListed = listed.some((font) => font.family.toLowerCase() === typed.toLowerCase());
  const typedValid = isFontChoice(typed);
  const missing = saved && !isFontAvailable(choice);
  const id = `settings-font-${role}`;

  const choose = (family: string) => {
    if (family === choice) return;
    client.setFont(role, family).then(
      () => setBrowsing(false),
      (error: unknown) => reportSaveError(formatErrorMessage(error)),
    );
  };

  const pick = (value: string) => {
    setQuery('');
    if (value === INSTALLED) {
      setBrowsing(true);
      return;
    }
    setBrowsing(false);
    return client.setFont(role, value);
  };

  return (
    <AppearanceField label={TEXT[role].label()} description={TEXT[role].description()}>
      <Dropdown
        options={[
          { value: DEFAULT_FONT, label: m.settings_font_default() },
          { value: SYSTEM_FONT, label: m.settings_font_system() },
          { value: INSTALLED, label: m.settings_font_installed() },
        ]}
        value={open ? INSTALLED : choice}
        onChange={pick}
        onError={reportSaveError}
        menuTitle={TEXT[role].label()}
        ariaLabel={TEXT[role].label()}
        id={id}
      />
      {open && (
        <div className={styles.browser}>
          <SearchBox
            value={query}
            onValueChange={setQuery}
            placeholder={m.settings_font_search()}
            ariaLabel={m.settings_font_search()}
          />
          {fonts === null ? (
            <p className={failed ? styles.error : styles.hint}>
              {failed ? m.settings_font_list_failed() : m.settings_font_list_loading()}
            </p>
          ) : (
            <div className={styles.list} role="group" aria-label={m.settings_font_list_aria()}>
              <VirtualScrollList
                items={listed}
                estimateSize={ROW_HEIGHT}
                getItemKey={(font) => font.family}
                row={({ item }) => (
                  <FontRow font={item} selected={item.family === choice} onChoose={choose} />
                )}
                empty={<p className={styles.hint}>{m.settings_font_list_empty()}</p>}
              />
            </div>
          )}
          {typed !== '' && !typedListed && typedValid && (
            <button type="button" className={styles.useTyped} onClick={() => choose(typed)}>
              {m.settings_font_use_typed({ name: typed })}
            </button>
          )}
          {typed !== '' && !typedValid && listed.length === 0 && (
            <p className={styles.error}>{m.settings_font_name_invalid()}</p>
          )}
          {missing && <p className={styles.hint}>{m.settings_font_name_missing()}</p>}
        </div>
      )}
    </AppearanceField>
  );
}

export default FontPicker;
