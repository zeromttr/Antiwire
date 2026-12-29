import {
  Component,
  lazy,
  Suspense,
  type ReactNode,
  useEffect,
  useLayoutEffect,
  useState,
  type ComponentType,
} from 'react';
import { Outlet, useNavigate } from 'react-router';
import { api } from '#lib/api/daemon.ts';
import { invoke, isNative, listen } from '#lib/bridge.ts';
import { StatusBar } from '#lib/components/shell/StatusBar.tsx';
import { TitleBar } from '#lib/components/shell/TitleBar.tsx';
import { ToastHost } from '#lib/components/shell/ToastHost.tsx';
import { TopNav } from '#lib/components/shell/TopNav.tsx';
import { ErrorBoundary } from '#lib/components/ui/ErrorBoundary.tsx';
import { ErrorFallback } from '#lib/components/ui/ErrorFallback.tsx';
import { m } from '#lib/i18n/messages.ts';
import {
  applyThemeSnapshot,
  persistThemeSnapshot,
  readPersistedThemeSnapshot,
} from '#lib/models/theme-snapshot.ts';
import { navigate, setNavigator } from '#lib/navigation.ts';
import { PreviewNotice } from '#lib/preview/PreviewNotice.tsx';
import { browserPreviewMode } from '#lib/preview/runtime.ts';
import { useSelector } from '#lib/state/reactive.ts';
import { client } from '#lib/stores/client.ts';
import { alertFeed } from '#lib/stores/alert-feed.ts';
import { connection } from '#lib/stores/connection.ts';
import { firewallRules } from '#lib/stores/firewall-rules.ts';
import { signerChanges } from '#lib/stores/signer-changes.ts';
import { toasts } from '#lib/stores/toasts.ts';
import { traffic } from '#lib/stores/traffic.ts';
import { windowActivity } from '#lib/stores/window-activity.ts';
import type { NotificationEvent } from '#lib/types/index.ts';
import { debugError, debugLog, isDebugEnabled } from '#lib/utils/debug.ts';
import { buildDebugBridge, publishDebugBridge } from '#lib/utils/debug-bridge.ts';
import { KeepAliveOutlet } from './KeepAliveOutlet.tsx';
import { supportsViewTransitions, withViewTransition } from './view-transition.ts';
import styles from './AppShell.module.css';

if (supportsViewTransitions) document.documentElement.classList.add('has-view-transitions');

interface OnboardingModalProps {
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  preferRecommendedDefaults?: boolean;
  onComplete?: () => void | Promise<void>;
}

// Lazy: onboarding shows once (first run / re-open from StatusBar) but pulls
// AlertDialog and its icons into the shell chunk paid by every route.
const OnboardingModal = lazy(
  () =>
    import('#lib/components/shell/OnboardingModal.tsx') as Promise<{
      default: ComponentType<OnboardingModalProps>;
    }>,
);

/** Theme boot shared by every window; must not block the shell. */
function bootTheme() {
  try {
    applyThemeSnapshot(
      (window as Window & { __antiwireTheme?: unknown }).__antiwireTheme ??
        readPersistedThemeSnapshot(),
    );
  } catch {
    /* Theme boot must not block the shell. */
  }
}

/** Blocks the browser context menu everywhere, and image/link dragging outside the inspector. */
function useChromeGuards(allowDrag: boolean) {
  useEffect(() => {
    const blockContextMenu = (event: Event) => event.preventDefault();
    const blockDragStart = (event: Event) => {
      if (allowDrag) return;
      event.preventDefault();
    };
    document.addEventListener('contextmenu', blockContextMenu, true);
    document.addEventListener('dragstart', blockDragStart, true);
    return () => {
      document.removeEventListener('contextmenu', blockContextMenu, true);
      document.removeEventListener('dragstart', blockDragStart, true);
    };
  }, [allowDrag]);
}

/** Installs react-router's navigate (with page transitions) for code outside React. */
function useInstalledNavigator(animated: boolean) {
  const routerNavigate = useNavigate();
  useLayoutEffect(() => {
    const plain = (to: string, options?: { replace?: boolean }) =>
      void routerNavigate(to, { replace: options?.replace });
    setNavigator(animated ? withViewTransition(plain) : plain);
    return () => setNavigator(null);
  }, [routerNavigate, animated]);
}

/**
 * Last-resort boundary around the whole shell: replacing the old route error page,
 * which had to bring its own styles because the root layout may have failed.
 */
class FatalBoundary extends ErrorBoundary {
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className={styles.kitError}>
        <ErrorFallback
          variant="fatal"
          error={this.state.error}
          reset={this.reset}
          // A side window has no dashboard: its role lets it run almost no daemon command.
          showHome={this.props.kind === undefined}
          showReload
        />
      </div>
    );
  }
}

function VisibleToasts() {
  const visible = useSelector(windowActivity, (activity) => activity.visible);
  return visible ? <ToastHost /> : null;
}

/** The main window: title bar with tabs, the routed page, status bar, toasts, onboarding. */
export function AppShell() {
  const [showOnboarding, setShowOnboarding] = useState(false);
  const onboardingDone = useSelector(client, (c) => c.state.onboardingDone);

  useInstalledNavigator(true);
  useChromeGuards(false);

  useEffect(() => {
    bootTheme();
  }, []);

  // Background mode: an unfocused window pauses decorative motion and slows live data.
  useEffect(() => windowActivity.start(), []);

  // The notification stream is the connection's heartbeat; main says when it ends.
  useEffect(() => {
    if (!isNative()) return;
    return listen('daemon://stream-closed', connection.lost);
  }, []);

  // The page that shows the review, which a system notification asks for.
  useEffect(() => {
    if (!isNative()) return;
    return listen('signer-review://open', () => {
      navigate('/alerts');
      signerChanges.setReviewing(true);
    });
  }, []);

  useEffect(() => {
    if (!isNative()) return;
    return listen('daemon-notification', (batch) => {
      // One toast per batch, for the newest alert: a burst of blocked connections would
      // otherwise replace toasts faster than anyone can read them. The Alerts page lists all.
      const newest = alertFeed.add(batch as NotificationEvent[]).at(-1);
      if (!newest || !windowActivity.visible) return;
      toasts.add(
        newest.title,
        newest.body,
        newest.severity === 'warn' || newest.severity === 'bad' ? 'var(--warn)' : 'var(--ok)',
      );
    });
  }, []);

  useEffect(() => {
    let cancelled = false;
    // The connection does not depend on the client settings, so it starts while they load.
    void connection.connect();
    void (async () => {
      try {
        await client.init();
      } catch (e) {
        console.error('[antiwire] client settings failed to load', e);
      }
      if (cancelled) return;
      if (!client.state.onboardingDone && !browserPreviewMode) {
        setShowOnboarding(true);
      }

      const debugWindow = window as Window & { __antiwireDebug?: Record<string, unknown> };
      // The full bridge (redacted daemon counts + openDevtools) is only
      // published in dev builds or when debug mode is enabled. Otherwise only
      // the enable/disable toggles exist, so page scripts cannot harvest
      // daemon telemetry or open devtools in production.
      publishDebugBridge(
        debugWindow as unknown as Record<string, unknown>,
        buildDebugBridge(
          // Read lazily so every `daemon()` call reports the current state
          // instead of the mount-time values.
          () => ({
            connected: connection.connected,
            connecting: connection.connecting,
            error: connection.error,
            rulesCount: firewallRules.rules.length,
            countryRulesCount: firewallRules.countryRules.length,
            notificationsCount: alertFeed.alerts.length,
            toastsCount: toasts.shown.length,
            socketCount: traffic.stats.activeConnections,
          }),
          { openDevtools: () => invoke<void>('open_devtools') },
          { dev: import.meta.env.DEV, debugEnabled: isDebugEnabled() },
        ),
      );

      if (isDebugEnabled()) {
        debugLog('app', 'debug mode active — helpers on window.__antiwireDebug');
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  async function completeOnboarding() {
    if (!client.state.onboardingDone) {
      await client.completeOnboarding();
    }
  }

  return (
    <FatalBoundary>
      <div className={styles.appShell}>
        <TitleBar nav={<TopNav />} />
        <PreviewNotice />
        <main className={styles.main}>
          {/* Keeps visited tabs mounted while hidden; each has its own error boundary. */}
          <KeepAliveOutlet />
        </main>
        <StatusBar onShowSetup={() => queueMicrotask(() => setShowOnboarding(true))} />
        <VisibleToasts />
        {showOnboarding && (
          <OnboardingErrorGuard onFail={() => setShowOnboarding(false)}>
            <Suspense fallback={null}>
              <OnboardingModal
                open={showOnboarding}
                onOpenChange={setShowOnboarding}
                preferRecommendedDefaults={!onboardingDone}
                onComplete={completeOnboarding}
              />
            </Suspense>
          </OnboardingErrorGuard>
        )}
      </div>
    </FatalBoundary>
  );
}

/**
 * The onboarding chunk failed to load (or render): close it so a later open
 * retries instead of leaving the shell stuck on a modal that can never render.
 */
class OnboardingErrorGuard extends Component<
  { onFail: () => void; children?: ReactNode },
  { failed: boolean }
> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch(error: unknown) {
    debugError('app', 'onboarding-load-failed', error);
    this.props.onFail();
  }

  render() {
    return this.state.failed ? null : this.props.children;
  }
}

/** A window for one page: its own title bar, no tabs, status bar or daemon connection. */
function SideWindow({ kind, label }: { kind: 'inspector' | 'history'; label: string }) {
  useInstalledNavigator(false);
  useChromeGuards(true);

  // Background mode applies to these windows too.
  useEffect(() => windowActivity.start(), []);

  // The window's title, which the system shows in the task bar and the window switcher.
  useEffect(() => {
    const previous = document.title;
    document.title = label;
    return () => {
      document.title = previous;
    };
  }, [label]);

  useEffect(() => {
    const onKeydown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') void api.closeWindow();
    };
    window.addEventListener('keydown', onKeydown);
    return () => window.removeEventListener('keydown', onKeydown);
  }, []);

  return (
    <FatalBoundary kind={kind}>
      <div className={styles.appShell}>
        <TitleBar label={label} maximizable={false} />
        <PreviewNotice />
        <main className={styles.main}>
          <ErrorBoundary kind={kind}>
            <Outlet />
          </ErrorBoundary>
        </main>
      </div>
    </FatalBoundary>
  );
}

/** The packet inspector window. It has a session of its own, so its theme is handed to it. */
export function InspectorShell() {
  useEffect(() => {
    bootTheme();
    if (!isNative()) return;
    const applyInspectedTheme = (value: unknown) => {
      persistThemeSnapshot(applyThemeSnapshot(value));
    };
    void api
      .getPacketInspectorTheme()
      .then(applyInspectedTheme)
      .catch(() => {});
    return listen('packet-inspector://theme', applyInspectedTheme);
  }, []);

  return <SideWindow kind="inspector" label={m.inspector_header()} />;
}

/** The application history window, in the theme, fonts and language of the main window. */
export function HistoryShell() {
  useEffect(() => {
    bootTheme();
    void client.init().catch((error: unknown) => {
      console.error('[antiwire] client settings failed to load', error);
    });
  }, []);

  return <SideWindow kind="history" label={m.app_history_header()} />;
}
