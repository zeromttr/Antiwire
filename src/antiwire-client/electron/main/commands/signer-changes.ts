import { z } from 'zod';
import { daemon } from '../daemon/connection';
import { DECISIONS, signerChangeToDto } from '../dto/signer-changes';
import { arg, command, noArgs, type CommandTable } from './define';

export const signerChangeCommands = {
  get_signer_changes: noArgs(async () =>
    (await daemon.unary('GetSignerChanges', {})).changes.map(signerChangeToDto),
  ),

  /** The daemon reads the whole program again before it trusts one, so this may take a while. */
  decide_signer_change: command(
    {
      id: arg.u64(),
      revision: arg.u64(),
      decision: z.enum(Object.keys(DECISIONS) as (keyof typeof DECISIONS)[]),
      giveAllowRules: z.boolean(),
    },
    async ({ decision, ...change }) => {
      const { success, message } = await daemon.unary(
        'DecideSignerChange',
        { ...change, decision: DECISIONS[decision] },
        'slow',
      );
      return { success, message };
    },
  ),
} satisfies Partial<CommandTable>;
