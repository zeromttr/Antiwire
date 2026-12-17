import { Checkbox } from '#lib/components/ui/Checkbox.tsx';
import { ChoiceCard } from '#lib/components/ui/ChoiceCard.tsx';
import { Dropdown } from '#lib/components/ui/Dropdown.tsx';
import { SettingsInput } from '#lib/components/ui/SettingsInput.tsx';
import { Toggle } from '#lib/components/ui/Toggle.tsx';
import { m } from '#lib/i18n/messages.ts';
import {
  providerOptionListForProtocol,
  resolveDnsProviderForProtocol,
  type DnsProtocol,
} from '#lib/models/dns-providers.ts';
import { onboardingCustomResolverInvalid } from '#lib/models/onboarding-settings.ts';
import { protocols, type StepProps } from './onboarding-steps';

// Styles: onboarding-steps.css (global, under `.step-body`).
export function ResolverStep({ choices, patch }: StepProps) {
  const providerOptions = providerOptionListForProtocol(choices.resolverProtocol);
  const safeProvider = resolveDnsProviderForProtocol(
    choices.resolverProtocol,
    choices.resolverProvider,
  );
  const customUrlInvalid = onboardingCustomResolverInvalid(choices);

  function selectProtocol(protocol: DnsProtocol) {
    patch('resolverProtocol', protocol);
    const nextProvider = resolveDnsProviderForProtocol(protocol, choices.resolverProvider);
    if (nextProvider !== choices.resolverProvider) {
      patch('resolverProvider', nextProvider);
    }
  }

  return (
    <>
      <div className="card">
        <div className="row">
          <span className="row-copy">
            <strong>{m.onboarding_resolver_title()}</strong>
          </span>
          <Toggle
            checked={choices.resolverEnabled}
            onCheckedChange={(value) => patch('resolverEnabled', value)}
            ariaLabel={m.onboarding_resolver_aria()}
          />
        </div>
        <div className="row row-field">
          <span className="row-copy">
            <label htmlFor="onboarding-dns-provider">
              <strong>{m.settings_remote_dns_provider_label()}</strong>
            </label>
            <small>
              {choices.resolverProtocol === 'doq'
                ? m.settings_dns_provider_hint_doq()
                : m.settings_dns_provider_hint_default()}
            </small>
          </span>
          <Dropdown
            id="onboarding-dns-provider"
            options={providerOptions}
            value={safeProvider}
            menuTitle={m.settings_remote_dns_provider_menu()}
            disabled={!choices.resolverEnabled}
            onChange={(value) => patch('resolverProvider', value)}
          />
        </div>
        {safeProvider === 'custom' && (
          <div className="row row-field">
            <span className="row-copy">
              <label htmlFor="onboarding-dns-custom-url">
                <strong>{m.settings_custom_resolver_url_label()}</strong>
              </label>
            </span>
            <SettingsInput
              id="onboarding-dns-custom-url"
              value={choices.resolverCustomUrl}
              invalid={customUrlInvalid}
              disabled={!choices.resolverEnabled}
              onInput={(e) => patch('resolverCustomUrl', e.currentTarget.value)}
              placeholder={m.settings_custom_resolver_url_placeholder()}
            />
          </div>
        )}
      </div>
      <div className="options" role="radiogroup" aria-label={m.onboarding_step_dns_title()}>
        {protocols.map((protocol) => {
          const selected = choices.resolverProtocol === protocol.id;
          return (
            <ChoiceCard
              key={protocol.id}
              role="radio"
              className="option"
              selected={selected}
              disabled={!choices.resolverEnabled}
              onClick={() => selectProtocol(protocol.id)}
            >
              <span className="mark">
                <Checkbox decorative round checked={selected} />
              </span>
              <span className="row-copy">
                <span className="option-title">
                  {protocol.name()}
                  <span className="option-summary">{protocol.summary()}</span>
                  {protocol.recommended && (
                    <span className="tag">{m.onboarding_recommended()}</span>
                  )}
                </span>
                <small>{protocol.detail()}</small>
              </span>
            </ChoiceCard>
          );
        })}
      </div>
    </>
  );
}

export default ResolverStep;
