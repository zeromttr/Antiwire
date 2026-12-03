import { ChevronRight } from 'lucide-react';
import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { m } from '#lib/i18n/messages.ts';
import shared from './DashboardPanel.module.css';

interface Props {
  /** The heading's id, for the panel's `aria-labelledby`. */
  id: string;
  title: string;
  /** Shown right after the title, e.g. a count. */
  badge?: ReactNode;
  sub: ReactNode;
  /** Where "View all" goes. */
  to: string;
}

/** A Dashboard list panel's title row: title, caption, and a "View all" link. */
export function PanelHeader({ id, title, badge, sub, to }: Props) {
  return (
    <div className={shared.header}>
      <h2 className={shared.title} id={id}>
        {title}
      </h2>
      {badge}
      <span className={shared.sub}>{sub}</span>
      <Link className={shared.link} to={to}>
        {m.dashboard_view_all()}
        <ChevronRight size={13} strokeWidth={2} aria-hidden="true" />
      </Link>
    </div>
  );
}
