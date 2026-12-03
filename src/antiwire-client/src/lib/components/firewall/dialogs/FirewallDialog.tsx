import type { KeyboardEvent, ReactNode } from 'react';
import DialogModal, { type DialogApi } from '#lib/components/ui/DialogModal.tsx';

interface Props {
  /** Controlled open state (was `bind:open`). */
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  title?: string;
  kicker?: string;
  describedBy?: string;
  /** While true the dialog cannot be dismissed: a rule is on its way to the daemon. */
  submitting?: boolean;
  /** Enter in a text field. */
  onSubmit?: () => void;
  children?: (api: DialogApi) => ReactNode;
}

export function FirewallDialog({
  open = false,
  onOpenChange,
  title = '',
  kicker = '',
  describedBy,
  submitting = false,
  onSubmit,
  children,
}: Props) {
  function handleKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key !== 'Enter' || event.nativeEvent.isComposing) return;
    // Only from a text field: on Cancel, Browse or a choice, Enter presses that control,
    // and must not create a rule.
    if (!(event.target instanceof HTMLInputElement)) return;
    event.preventDefault();
    onSubmit?.();
  }

  return (
    <DialogModal
      open={open}
      onOpenChange={onOpenChange}
      title={title}
      kicker={kicker}
      describedBy={describedBy}
      submitting={submitting}
      onKeyDown={handleKeyDown}
    >
      {children}
    </DialogModal>
  );
}

export default FirewallDialog;
