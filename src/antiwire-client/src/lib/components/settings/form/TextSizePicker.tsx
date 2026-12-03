import { TEXT_SCALES } from '#shared/appearance.ts';
import { Dropdown } from '#lib/components/ui/Dropdown.tsx';
import { m } from '#lib/i18n/messages.ts';
import { useSelector } from '#lib/state/reactive.ts';
import { client } from '#lib/stores/client.ts';
import { daemon } from '#lib/stores/daemon.ts';
import { formatPercent } from '#lib/utils/index.ts';
import { AppearanceField } from './AppearanceField.tsx';

function reportSaveError(message: string) {
  daemon.addToast(m.settings_toast_save_failed_title(), message, 'var(--bad)');
}

/** Text size in percent. The windows zoom by it, so the layout scales with the text. */
export function TextSizePicker() {
  const textScale = useSelector(client, (c) => c.state.textScale);
  return (
    <AppearanceField label={m.settings_text_size_label()} description={m.settings_text_size_desc()}>
      <Dropdown
        options={TEXT_SCALES.map((percent) => ({
          value: String(percent),
          label: formatPercent(percent / 100),
        }))}
        value={String(textScale)}
        onChange={(value) => client.setTextScale(Number(value))}
        onError={reportSaveError}
        menuTitle={m.settings_text_size_label()}
        ariaLabel={m.settings_text_size_label()}
        id="settings-text-size"
      />
    </AppearanceField>
  );
}

export default TextSizePicker;
