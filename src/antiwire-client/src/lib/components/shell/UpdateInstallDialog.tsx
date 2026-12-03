import { Download } from 'lucide-react';
import { Button } from '#lib/components/ui/Button.tsx';
import { DialogModal } from '#lib/components/ui/DialogModal.tsx';
import { m } from '#lib/i18n/messages.ts';
import { shallowEqual, useSelector } from '#lib/state/reactive.ts';
import { updates } from '#lib/stores/updates.ts';
import styles from './UpdateInstallDialog.module.css';

/**
 * Asks before installing the update the status bar offers. The status bar loads it the
 * first time it opens, so the dialog library stays out of the start-up bundle.
 */
export function UpdateInstallDialog() {
  const update = useSelector(
    updates,
    (u) => ({
      status: u.status,
      dialogOpen: u.installDialogOpen,
      submitting: u.installSubmitting,
      error: u.installError,
    }),
    shallowEqual,
  );
  const updateStatus = update.status;
  const availableVersion = updateStatus?.availableVersion ?? '';

  return (
    <DialogModal
      open={update.dialogOpen}
      onOpenChange={updates.setInstallDialogOpen}
      title={m.shell_update_dialog_title({ version: availableVersion })}
      icon={Download}
      describedBy="update-dialog-desc"
      maxWidth="440px"
      submitting={update.submitting}
      footer={
        <>
          <Button
            variant="secondary"
            disabled={update.submitting}
            onClick={() => updates.setInstallDialogOpen(false)}
          >
            {m.shell_update_dialog_later()}
          </Button>
          {/* The status can change while the dialog is open, to a failure with nothing to retry. */}
          <Button
            variant="primary"
            disabled={update.submitting || !availableVersion}
            onClick={() => void updates.install()}
          >
            {m.shell_update_dialog_install()}
          </Button>
        </>
      }
    >
      <div id="update-dialog-desc" className={styles.updateDialog}>
        {updateStatus?.notes && (
          <>
            <span className={styles.updateLabel}>{m.shell_update_dialog_notes()}</span>
            <p className={styles.updateNotes}>{updateStatus.notes}</p>
          </>
        )}
        {update.error ? (
          <p className={styles.updateFailure}>
            {m.shell_update_dialog_failed({ detail: update.error })}
          </p>
        ) : updateStatus?.state === 'failed' ? (
          <p className={styles.updateFailure}>
            {m.shell_update_dialog_failed({ detail: updateStatus.detail })}
          </p>
        ) : null}
        <p>{m.shell_update_dialog_body()}</p>
      </div>
    </DialogModal>
  );
}

export default UpdateInstallDialog;
