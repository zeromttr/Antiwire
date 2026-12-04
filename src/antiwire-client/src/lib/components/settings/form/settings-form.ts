import type { SettingsDto } from '#lib/api/daemon.ts';
import { m } from '#lib/i18n/messages.ts';
import { providerOptionsForProtocol } from '#lib/models/dns-providers.ts';
import {
  isValidOptionalAddressList,
  isValidOptionalHostname,
  isValidOptionalHttpUrl,
  isValidOptionalResolverUrl,
  isValidPort,
} from '#lib/models/settings-validation.ts';

export type SettingsSection =
  | 'General'
  | 'Notifications'
  | 'Activity'
  | 'DNS'
  | 'Network Mapping'
  | 'Event Forwarding'
  | 'AI'
  | 'Updates'
  | 'About';

export const DEFAULT_DNS_PROTOCOL = 'doh';
export const DEFAULT_DNS_PROVIDER = 'cloudflare';
export const DOQ_FALLBACK_PROVIDER = 'quad9';

export function dnsProtocol(settings: SettingsDto): string {
  return settings.dnsProtocol || DEFAULT_DNS_PROTOCOL;
}

export function dnsProviderOptions(settings: SettingsDto): Record<string, string> {
  return providerOptionsForProtocol(dnsProtocol(settings));
}

export function dnsProviderOptionList(settings: SettingsDto): { value: string; label: string }[] {
  return Object.entries(dnsProviderOptions(settings)).map(([value, label]) => ({
    value,
    label,
  }));
}

export function safeDnsProvider(settings: SettingsDto): string {
  const options = dnsProviderOptions(settings);
  const current = (settings.dohProvider || DEFAULT_DNS_PROVIDER).trim();
  return current in options ? current : (Object.keys(options)[0] ?? DEFAULT_DNS_PROVIDER);
}

export function applyDnsProtocol(settings: SettingsDto, protocol: string): SettingsDto {
  const next = { ...settings, dnsProtocol: protocol };
  const provider = (next.dohProvider || DEFAULT_DNS_PROVIDER).trim();
  const options = providerOptionsForProtocol(protocol);
  if (!(provider in options)) {
    next.dohProvider = protocol === 'doq' ? DOQ_FALLBACK_PROVIDER : DEFAULT_DNS_PROVIDER;
  }
  return next;
}

/*
 * A field is only checked while the form shows it: a value nobody can see must not
 * block saving. The resolver's fields are hidden while the resolver is off, and a
 * sink's while that sink is off; the daemon reads neither then.
 */
export function customResolverInvalid(settings: SettingsDto | null): boolean {
  return (
    settings != null &&
    settings.dnsResolverEnabled &&
    settings.dohProvider === 'custom' &&
    !isValidOptionalResolverUrl(settings.dohCustomUrl)
  );
}

export function customBootstrapInvalid(settings: SettingsDto | null): boolean {
  return (
    settings != null &&
    settings.dnsResolverEnabled &&
    settings.dohProvider === 'custom' &&
    !isValidOptionalAddressList(settings.dohCustomBootstrap)
  );
}

function validRetentionDays(days: number): boolean {
  return Number.isInteger(days) && days >= 1;
}

export function retentionDaysInvalid(settings: SettingsDto | null): boolean {
  return (
    settings != null &&
    settings.logRetentionEnabled &&
    !validRetentionDays(settings.logRetentionDays)
  );
}

/** The scan interval is always on screen. The daemon raises a short one to its minimum. */
export function scanIntervalInvalid(settings: SettingsDto | null): boolean {
  return (
    settings != null &&
    !(
      Number.isInteger(settings.networkMappingIntervalMinutes) &&
      settings.networkMappingIntervalMinutes >= 0
    )
  );
}

export function siemHostInvalid(settings: SettingsDto | null): boolean {
  return (
    settings != null &&
    settings.siemSyslogEnabled &&
    !isValidOptionalHostname(settings.wazuhManagerHost)
  );
}

export function siemPortInvalid(settings: SettingsDto | null): boolean {
  return settings != null && settings.siemSyslogEnabled && !isValidPort(settings.wazuhManagerPort);
}

export function siemUrlInvalid(settings: SettingsDto | null): boolean {
  return (
    settings != null && settings.siemWebhookEnabled && !isValidOptionalHttpUrl(settings.siemUrl)
  );
}

export function settingsFieldsValid(settings: SettingsDto | null): boolean {
  return (
    !retentionDaysInvalid(settings) &&
    !scanIntervalInvalid(settings) &&
    !customResolverInvalid(settings) &&
    !customBootstrapInvalid(settings) &&
    !siemHostInvalid(settings) &&
    !siemPortInvalid(settings) &&
    !siemUrlInvalid(settings)
  );
}

/**
 * The settings as they are sent. A number that is not valid in a field the form hides
 * goes back to its saved value: nobody can see it to correct it, the daemon does not
 * read it, and the main process refuses a request that carries it.
 */
export function settingsToSubmit(settings: SettingsDto, saved: SettingsDto | null): SettingsDto {
  const next = { ...settings };
  if (!settings.logRetentionEnabled && !validRetentionDays(settings.logRetentionDays)) {
    next.logRetentionDays = saved?.logRetentionDays ?? 1;
  }
  if (!settings.siemSyslogEnabled && !isValidPort(settings.wazuhManagerPort)) {
    next.wazuhManagerPort = saved?.wazuhManagerPort ?? 0;
  }
  return next;
}

export function showSave(input: {
  connected: boolean;
  settings: SettingsDto | null;
  section: string;
  isDirty: boolean;
  fieldsValid: boolean;
}): boolean {
  return (
    input.connected &&
    input.settings !== null &&
    input.section !== 'About' &&
    input.isDirty &&
    input.fieldsValid
  );
}

export function siemProtocolOptions(): { value: string; label: string }[] {
  return [
    { value: 'udp', label: m.settings_siem_protocol_udp() },
    { value: 'tcp', label: m.settings_siem_protocol_tcp() },
    { value: 'tls', label: m.settings_siem_protocol_tls() },
  ];
}

/** The daemon reads the protocol case-insensitively and treats anything else as UDP. */
export function siemProtocolValue(protocol: string): 'tcp' | 'tls' | 'udp' {
  const normalized = protocol.trim().toLowerCase();
  return normalized === 'tcp' || normalized === 'tls' ? normalized : 'udp';
}
