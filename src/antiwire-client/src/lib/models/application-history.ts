/** Where one application has run from, and what signatures its programs carried. */

import { count, list, oneOf, record, text } from '#lib/utils/untyped.ts';

export const SIGNATURE_STATUSES = [
  'verified',
  'expired',
  'unsigned',
  'ad_hoc',
  'invalid',
  'untrusted',
  'distrusted',
  'unknown',
] as const;

export type SignatureStatus = (typeof SIGNATURE_STATUSES)[number];

/** Times are unix seconds; 0 when unknown. */
export type ApplicationLocation = {
  appPath: string;
  firstSeen: number;
  lastSeen: number;
};

/** A time during which the application's programs carried one signature. */
export type ApplicationSignature = {
  /** The program it was first seen on. */
  appPath: string;
  status: SignatureStatus;
  /** Empty when the signature names nobody, or in a way the daemon cannot read. */
  signer: string;
  firstSeen: number;
  lastSeen: number;
};

/** A program of the same name in an unrelated folder: an application of its own. */
export type SameNamedApplication = {
  appId: number;
  appPath: string;
  firstSeen: number;
};

/** Every list has the latest first. */
export type ApplicationHistory = {
  applicationName: string;
  applicationPath: string;
  firstSeen: number;
  locations: ApplicationLocation[];
  /** Empty when no signature could be checked yet, which does not mean that there is none. */
  signatures: ApplicationSignature[];
  /** The daemon's operating system has signatures on programs to check. */
  signaturesSupported: boolean;
  sameName: SameNamedApplication[];
};

export function normalizeApplicationHistory(raw: unknown): ApplicationHistory {
  const d = record(raw);
  return {
    applicationName: text(d.applicationName),
    applicationPath: text(d.applicationPath),
    firstSeen: count(d.firstSeen),
    locations: list(d.locations)
      .map((item) => ({
        appPath: text(item.appPath),
        firstSeen: count(item.firstSeen),
        lastSeen: count(item.lastSeen),
      }))
      .filter((item) => item.appPath),
    signatures: list(d.signatures).map((item) => ({
      appPath: text(item.appPath),
      status: oneOf(item.status, SIGNATURE_STATUSES, 'unknown'),
      signer: text(item.signer),
      firstSeen: count(item.firstSeen),
      lastSeen: count(item.lastSeen),
    })),
    signaturesSupported: d.signaturesSupported === true,
    sameName: list(d.sameName)
      .map((item) => ({
        appId: count(item.appId),
        appPath: text(item.appPath),
        firstSeen: count(item.firstSeen),
      }))
      .filter((item) => item.appId > 0),
  };
}
