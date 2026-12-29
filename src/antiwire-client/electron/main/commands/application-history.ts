import { daemon } from '../daemon/connection';
import { applicationHistoryToDto } from '../dto/application-history';
import { openHistoryWindow } from '../windows';
import { arg, command, type CommandTable } from './define';

/** The daemon's row ids start at 1; 0 stands for an owner that is no application. */
const application = { applicationId: arg.i32().positive() };

export const applicationHistoryCommands = {
  open_application_history: command(application, ({ applicationId }) =>
    openHistoryWindow(applicationId),
  ),

  get_application_history: command(application, async ({ applicationId }) =>
    applicationHistoryToDto(await daemon.unary('GetApplicationHistory', { appId: applicationId })),
  ),
} satisfies Partial<CommandTable>;
