import type { Script, ScriptKind, ScriptRun } from '../daemon/messages';
import { signatureStatusName } from './application-history';
import { pick } from './pick';

const KIND_NAMES: Record<string, string> = {
  SCRIPT_KIND_FILE: 'file',
  SCRIPT_KIND_MODULE: 'module',
  SCRIPT_KIND_TASK: 'task',
  SCRIPT_KIND_PACKAGE: 'package',
  SCRIPT_KIND_INLINE: 'inline',
};

/** The name the renderer knows a kind by. One this proto does not know reads as `file`. */
function kindName(kind: ScriptKind): string {
  return (typeof kind === 'string' && KIND_NAMES[kind]) || 'file';
}

/** `null` when there was no script. */
export function scriptToDto(script: Script | null | undefined) {
  if (!script) return null;
  return {
    ...pick(script, ['name', 'path', 'runtime'] as const),
    kind: kindName(script.kind),
  };
}

/** The run of a script, with its signatures and parents; `null` when there was none. */
export function scriptRunToDto(run: ScriptRun | null | undefined) {
  if (!run) return null;
  return {
    script: scriptToDto(run.script),
    scriptSignatureStatus: signatureStatusName(run.scriptSignatureStatus),
    scriptSigner: run.scriptSigner,
    programSignatureStatus: signatureStatusName(run.programSignatureStatus),
    programSigner: run.programSigner,
    parents: run.parents.map((parent) => ({
      ...pick(parent, ['name', 'path', 'script'] as const),
      signatureStatus: signatureStatusName(parent.signatureStatus),
      signer: parent.signer,
    })),
  };
}

export type ScriptRunDto = NonNullable<ReturnType<typeof scriptRunToDto>>;
