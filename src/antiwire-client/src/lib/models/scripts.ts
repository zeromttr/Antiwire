/** What a runtime such as Node.js or Python was running, and the processes that led to it. */

import { m } from '#lib/i18n/messages.ts';
import { SIGNATURE_STATUSES, type SignatureStatus } from '#lib/models/application-history.ts';
import { applicationFileName } from '#lib/utils/application-path.ts';
import { list, oneOf, record, text } from '#lib/utils/untyped.ts';

const SCRIPT_KINDS = ['file', 'module', 'task', 'package', 'inline'] as const;

export type ScriptKind = (typeof SCRIPT_KINDS)[number];

/** A signature's status is `unknown` when it was not checked or could not be told. */
export type ScriptParent = {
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

export type ScriptRun = {
  script: Script;
  scriptSignatureStatus: SignatureStatus;
  scriptSigner: string;
  /** The signature of the application the script ran through. */
  programSignatureStatus: SignatureStatus;
  programSigner: string;
  /** The nearest first. */
  parents: ScriptParent[];
};

function normalizeSignature(
  status: unknown,
  signer: unknown,
): Pick<ScriptParent, 'signatureStatus' | 'signer'> {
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

export function normalizeScriptRun(raw: unknown): ScriptRun | undefined {
  const d = record(raw);
  const script = normalizeScript(d.script);
  if (!script) return undefined;
  const own = normalizeSignature(d.scriptSignatureStatus, d.scriptSigner);
  const program = normalizeSignature(d.programSignatureStatus, d.programSigner);
  return {
    script,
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

/** The processes that led to a script, the first to start on top and its application last. */
export function processChain(
  run: ScriptRun,
  applicationName: string,
  applicationPath: string,
): ScriptParent[] {
  return [
    ...run.parents.toReversed(),
    {
      name: applicationFileName(applicationPath) || applicationName,
      path: applicationPath,
      script: scriptName(run.script),
      signatureStatus: run.programSignatureStatus,
      signer: run.programSigner,
    },
  ];
}
