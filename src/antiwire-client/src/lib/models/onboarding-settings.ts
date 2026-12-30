import type { SettingsDto } from '../api/daemon';
import {
  DEFAULT_DNS_PROTOCOL,
  DNS_PROTOCOLS,
  resolveDnsProviderForProtocol,
  type DnsProtocol,
} from './dns-providers';
import { isValidOptionalResolverUrl } from './settings-validation';
import {
  RECOMMENDED_BLOCKLIST_IDS,
  parseBlocklistSelection,
  serializeBlocklistSelection,
} from './blocklists';

export const RETENTION_OPTIONS = [15, 30, 90, 180, 365, 'unlimited'] as const;

export type RetentionChoice = (typeof RETENTION_OPTIONS)[number];

export interface OnboardingChoices {
  resolverEnabled: boolean;
  resolverProtocol: DnsProtocol;
  resolverProvider: string;
  resolverCustomUrl: string;
  blocklistIds: string[];
  geoIpEnabled: boolean;
  desktopNotifications: boolean;
  signerChangeNotifications: boolean;
  newConnectionAlerts: boolean;
  newApplicationAlerts: boolean;
  threatAlerts: boolean;
  retention: RetentionChoice;
}

export function onboardingCustomResolverInvalid(choices: OnboardingChoices | null): boolean {
  return (
    choices != null &&
    choices.resolverEnabled &&
    choices.resolverProvider === 'custom' &&
    !isValidOptionalResolverUrl(choices.resolverCustomUrl)
  );
}

function retentionChoice(settings: SettingsDto): RetentionChoice {
  if (!settings.logRetentionEnabled) return 'unlimited';
  return RETENTION_OPTIONS.includes(settings.logRetentionDays as RetentionChoice)
    ? (settings.logRetentionDays as RetentionChoice)
    : 30;
}

export function onboardingChoicesFromSettings(
  settings: SettingsDto,
  recommendBlocklists = false,
): OnboardingChoices {
  const selected = settings.hostsBlocklistEnabled
    ? [...parseBlocklistSelection(settings.hostsBlocklistSelectedLists)]
    : recommendBlocklists
      ? [...RECOMMENDED_BLOCKLIST_IDS]
      : [];
  const resolverProtocol: DnsProtocol = (DNS_PROTOCOLS as readonly string[]).includes(
    settings.dnsProtocol,
  )
    ? (settings.dnsProtocol as DnsProtocol)
    : DEFAULT_DNS_PROTOCOL;

  return {
    resolverEnabled: settings.dnsResolverEnabled,
    resolverProtocol,
    resolverProvider: resolveDnsProviderForProtocol(resolverProtocol, settings.dohProvider),
    resolverCustomUrl: settings.dohCustomUrl,
    blocklistIds: selected,
    geoIpEnabled: settings.geoIpEnabled,
    desktopNotifications: settings.notifyEveryConnection,
    signerChangeNotifications: settings.notifySignerChange,
    newConnectionAlerts: settings.notifyNewConnection,
    newApplicationAlerts: settings.notifyNewApp,
    threatAlerts: settings.notifyThreatDetected,
    retention: retentionChoice(settings),
  };
}

export function applyOnboardingChoices(
  settings: SettingsDto,
  choices: OnboardingChoices,
): SettingsDto {
  const blocklistIds = new Set(choices.blocklistIds);
  const provider = resolveDnsProviderForProtocol(
    choices.resolverProtocol,
    choices.resolverProvider,
  );

  return {
    ...settings,
    dnsResolverEnabled: choices.resolverEnabled,
    dnsProtocol: choices.resolverProtocol,
    dohProvider: provider,
    dohCustomUrl: choices.resolverCustomUrl,
    hostsBlocklistEnabled: blocklistIds.size > 0,
    hostsBlocklistSelectedLists: serializeBlocklistSelection(blocklistIds),
    geoIpEnabled: choices.geoIpEnabled,
    notifyEveryConnection: choices.desktopNotifications,
    notifySignerChange: choices.signerChangeNotifications,
    notifyNewConnection: choices.newConnectionAlerts,
    notifyNewApp: choices.newApplicationAlerts,
    notifyThreatDetected: choices.threatAlerts,
    logRetentionEnabled: choices.retention !== 'unlimited',
    logRetentionDays:
      choices.retention === 'unlimited' ? settings.logRetentionDays : choices.retention,
  };
}
