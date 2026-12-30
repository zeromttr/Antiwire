// Reads a mutable workspace while rendering, so React Compiler must not
// cache it (see src/lib/state/compiler-opt-out.test.ts).
'use no memo';

import type { SettingsDto } from '#lib/api/daemon.ts';
import { SettingsGroup } from '#lib/components/settings/form/SettingsGroup.tsx';
import { SettingsToggleRow as ToggleRow } from '#lib/components/settings/form/SettingsToggleRow.tsx';
import { m } from '#lib/i18n/messages.ts';
import { useReactive } from '#lib/state/reactive.ts';
import { firewallRules } from '#lib/stores/firewall-rules.ts';
import { windowPlatform } from '#lib/utils/window-platform.ts';
import type { SettingsWorkspace } from './settings-workspace.ts';

interface Props {
  set: SettingsWorkspace;
  settings: SettingsDto;
}

/** iCloud Private Relay exists on macOS only, and so does the setting that makes room for it. */
const offersPrivateRelayCompatibility = windowPlatform() === 'macos';
/**
 * Only Windows has to choose: without a driver it can block DNS that apps send past the
 * resolver, but not redirect it, and a block can leave such an app without the internet.
 * Linux and macOS redirect it.
 */
const offersDnsBypassBlocking = windowPlatform() === 'windows';
/** Programs on Linux carry no signature. */
const checksSigners = windowPlatform() !== 'linux';

/** Everything that decides what the firewall blocks, apart from the user's own rules. */
export function SettingsFirewallPanel({ set, settings }: Props) {
  // A program can only be blocked where the firewall can tell programs apart.
  const { applicationRulesSupported } = useReactive(firewallRules);

  return (
    <div className="settings-groups">
      <SettingsGroup
        title={m.settings_group_rules_title()}
        description={m.settings_group_rules_desc()}
      >
        <ToggleRow
          label={m.settings_persist_rules_label()}
          description={m.settings_persist_rules_desc()}
          checked={settings.persistRulesOffline}
          onCheckedChange={(v) => set.patch('persistRulesOffline', v)}
        />
      </SettingsGroup>

      {checksSigners && applicationRulesSupported && (
        <SettingsGroup
          title={m.signer_review_title()}
          description={m.settings_group_signers_desc()}
        >
          <ToggleRow
            label={m.settings_block_signer_label()}
            description={m.settings_block_signer_desc()}
            warning={m.settings_block_signer_warning()}
            checked={settings.blockSignerChange}
            onCheckedChange={(v) => set.patch('blockSignerChange', v)}
          />
        </SettingsGroup>
      )}

      <SettingsGroup
        title={m.settings_group_dns_bypass_title()}
        description={m.settings_group_dns_bypass_desc()}
      >
        <ToggleRow
          label={m.settings_doh_blocking_label()}
          description={m.settings_doh_blocking_desc()}
          checked={settings.dohBlockingEnabled && !settings.privateRelayCompatibility}
          disabled={settings.privateRelayCompatibility}
          onCheckedChange={(v) => set.patch('dohBlockingEnabled', v)}
        />
        {offersDnsBypassBlocking && (
          <ToggleRow
            label={m.settings_dns_bypass_block_label()}
            description={
              settings.windivertSupported
                ? `${m.settings_dns_bypass_block_desc()} ${m.settings_dns_bypass_block_windivert_note()}`
                : m.settings_dns_bypass_block_desc()
            }
            warning={m.settings_dns_bypass_block_warning()}
            checked={settings.dnsBypassBlockingEnabled}
            // WinDivert redirects these lookups, so there is nothing left to block.
            disabled={settings.windivertEnabled}
            onCheckedChange={(v) => set.patch('dnsBypassBlockingEnabled', v)}
          />
        )}
      </SettingsGroup>

      {offersPrivateRelayCompatibility && (
        <SettingsGroup
          title={m.settings_group_private_relay_title()}
          description={m.settings_group_private_relay_desc()}
        >
          <ToggleRow
            label={m.settings_private_relay_label()}
            tag={m.settings_experimental_tag()}
            description={m.settings_private_relay_desc()}
            warning={m.settings_private_relay_warning()}
            checked={settings.privateRelayCompatibility}
            onCheckedChange={(v) => set.patch('privateRelayCompatibility', v)}
          />
        </SettingsGroup>
      )}
    </div>
  );
}
