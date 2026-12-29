import { isNative } from '../bridge.ts';
import { navigate } from '../navigation.ts';
import { resolvePreviewMode } from './mode';

// Choose once per document: client-side route changes retain the chosen scenario.
// DEV is replaced by Vite, so production and every native runtime keep real IPC.
export const browserPreviewMode = resolvePreviewMode(
  import.meta.env?.DEV === true,
  typeof window !== 'undefined',
  isNative(),
  typeof window === 'undefined' ? '' : window.location.search,
);

export async function callBrowserPreview(
  command: string,
  args?: Record<string, unknown>,
): Promise<unknown> {
  if (!browserPreviewMode) throw new Error('Browser preview is disabled');
  if (browserPreviewMode === 'offline') {
    if (command === 'connect_daemon') return false;
    throw new Error('Browser preview: offline scenario');
  }
  const { previewBackend } = await import('./backend');
  if (command === 'close_window') {
    // Back to the page that opens this window.
    navigate(window.location.pathname === '/application-history' ? '/records' : '/capture');
    return;
  }
  const result = previewBackend.call(command, args);
  if (command === 'open_packet_inspector') {
    navigate('/inspector');
  } else if (command === 'open_application_history') {
    navigate(`/application-history?app=${String(args?.applicationId)}`);
  }
  return result;
}
