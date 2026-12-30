/** What a connection came from: a program, the script it ran, and what started it. */

import { m } from '#lib/i18n/messages.ts';
import { SIGNATURE_STATUSES, type SignatureStatus } from '#lib/models/application-history.ts';
import { applicationFileName } from '#lib/utils/application-path.ts';
import { list, oneOf, record, text } from '#lib/utils/untyped.ts';

const SCRIPT_KINDS = ['file', 'module', 'task', 'package', 'inline'] as const;

export type ScriptKind = (typeof SCRIPT_KINDS)[number];

/** A signature's status is `unknown` when it was not checked or could not be told. */
export type OriginParent = {
  name: string;
  path: string;
  /** The script it was running itself; empty when it ran none. */
  script: string;
  signatureStatus: SignatureStatus;
  signer: string;
};

export type Script = {
  /** The file name, module, task or package. Empty for inline code. */
  name: string;
  /** Empty for what is no file. */
  path: string;
  runtime: string;
  kind: ScriptKind;
};

export type Origin = {
  /** Absent when the application ran none, or that is not known. */
  script?: Script;
  scriptSignatureStatus: SignatureStatus;
  scriptSigner: string;
  /** The signature of the application that made the connection. */
  programSignatureStatus: SignatureStatus;
  programSigner: string;
  /** The nearest first. */
  parents: OriginParent[];
};

function normalizeSignature(
  status: unknown,
  signer: unknown,
): Pick<OriginParent, 'signatureStatus' | 'signer'> {
  return { signatureStatus: oneOf(status, SIGNATURE_STATUSES, 'unknown'), signer: text(signer) };
}

export function normalizeScript(raw: unknown): Script | undefined {
  if (!raw) return undefined;
  const d = record(raw);
  return {
    name: text(d.name),
    path: text(d.path),
    runtime: text(d.runtime),
    kind: oneOf(d.kind, SCRIPT_KINDS, 'file'),
  };
}

export function normalizeOrigin(raw: unknown): Origin | undefined {
  if (!raw) return undefined;
  const d = record(raw);
  const own = normalizeSignature(d.scriptSignatureStatus, d.scriptSigner);
  const program = normalizeSignature(d.programSignatureStatus, d.programSigner);
  return {
    script: normalizeScript(d.script),
    scriptSignatureStatus: own.signatureStatus,
    scriptSigner: own.signer,
    programSignatureStatus: program.signatureStatus,
    programSigner: program.signer,
    parents: list(d.parents).map((parent) => ({
      name: text(parent.name),
      path: text(parent.path),
      script: text(parent.script),
      ...normalizeSignature(parent.signatureStatus, parent.signer),
    })),
  };
}

export function scriptName(script: Script): string {
  return script.name || m.script_inline({ runtime: script.runtime });
}

/**
 * Who a connection is from, as a list names it: the script and what it ran through, or the
 * application alone.
 */
export function connectionOrigin(
  applicationName: string,
  script: Script | undefined,
): { name: string; via: string } {
  if (!script) return { name: applicationName, via: '' };
  return { name: scriptName(script), via: m.script_via({ application: applicationName }) };
}

/** The processes that led to a connection, the first to start on top and its application last. */
export function processChain(
  origin: Origin,
  applicationName: string,
  applicationPath: string,
): OriginParent[] {
  // `svchost.exe::Dnscache`: the name says both, and the end of the path is no file name.
  const isHosted = applicationPath.includes('::');
  return [
    ...origin.parents.toReversed(),
    {
      name: (!isHosted && applicationFileName(applicationPath)) || applicationName,
      path: applicationPath,
      script: origin.script ? scriptName(origin.script) : '',
      signatureStatus: origin.programSignatureStatus,
      signer: origin.programSigner,
    },
  ];
}
