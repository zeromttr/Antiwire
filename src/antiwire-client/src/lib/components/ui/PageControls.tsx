import { ChevronLeft, ChevronRight } from 'lucide-react';
import { m } from '#lib/i18n/messages.ts';
import Button from './Button.tsx';

interface Props {
  back: boolean;
  forward: boolean;
  onPrevious: () => void;
  onNext: () => void;
}

export function PageControls({ back, forward, onPrevious, onNext }: Props) {
  return (
    <>
      <Button
        variant="ghost"
        size="sm"
        iconOnly
        aria-label={m.records_page_previous_aria()}
        disabled={!back}
        onClick={onPrevious}
      >
        <ChevronLeft size={14} strokeWidth={2} />
      </Button>
      <Button
        variant="ghost"
        size="sm"
        iconOnly
        aria-label={m.records_page_next_aria()}
        disabled={!forward}
        onClick={onNext}
      >
        <ChevronRight size={14} strokeWidth={2} />
      </Button>
    </>
  );
}
