import type { ApplicationHistoryResponse, SignatureStatus } from '../daemon/messages';
import { pick } from './pick';

const STATUS_NAMES: Record<string, string> = {
  SIGNATURE_STATUS_VERIFIED: 'verified',
  SIGNATURE_STATUS_EXPIRED: 'expired',
  SIGNATURE_STATUS_UNSIGNED: 'unsigned',
  SIGNATURE_STATUS_AD_HOC: 'ad_hoc',
  SIGNATURE_STATUS_INVALID: 'invalid',
  SIGNATURE_STATUS_UNTRUSTED: 'untrusted',
  SIGNATURE_STATUS_DISTRUSTED: 'distrusted',
};

/** The name the renderer knows a status by. One this proto does not know is `unknown`. */
export function signatureStatusName(status: SignatureStatus): string {
  return (typeof status === 'string' && STATUS_NAMES[status]) || 'unknown';
}

export function applicationHistoryToDto(r: ApplicationHistoryResponse) {
  return {
    applicationName: r.appName,
    applicationPath: r.appPath,
    firstSeen: r.firstSeen,
    locations: r.locations.map((location) =>
      pick(location, ['appPath', 'firstSeen', 'lastSeen'] as const),
    ),
    signatures: r.signatures.map((signature) => ({
      ...pick(signature, ['appPath', 'signer', 'firstSeen', 'lastSeen'] as const),
      status: signatureStatusName(signature.status),
    })),
    signaturesSupported: r.signaturesSupported,
    sameName: r.sameName.map((app) => pick(app, ['appId', 'appPath', 'firstSeen'] as const)),
  };
}
