import { beforeEach, describe, expect, it, mock } from 'bun:test';
import type { UpdateNotice } from '#shared/ipc';
import { UpdateNotification, type NoticeHandlers } from './update-notification';

function notice(version: string): UpdateNotice {
  return { version, title: 'Update available', body: `Antiwire ${version}`, action: 'Install…' };
}

/** A desktop that records what is on screen; closing one reports it, as Linux does. */
function desktop() {
  const saved = { version: '' };
  const onScreen = new Map<string, NoticeHandlers>();
  const host = {
    show: mock((shown: UpdateNotice, handlers: NoticeHandlers) => {
      onScreen.set(shown.version, handlers);
      return () => {
        onScreen.delete(shown.version);
        handlers.onDismiss();
      };
    }),
    open: mock(() => {}),
    acknowledged: mock(async () => saved.version),
    acknowledge: mock(async (version: string) => {
      saved.version = version;
    }),
  };
  return { host, onScreen, saved };
}

describe('UpdateNotification', () => {
  let screen: ReturnType<typeof desktop>;
  let updates: UpdateNotification;
  beforeEach(() => {
    screen = desktop();
    updates = new UpdateNotification(screen.host);
  });

  it('shows one notification per release, however often it is asked', async () => {
    await updates.show(notice('0.3.0'));
    await updates.show(notice('0.3.0'));
    expect(screen.host.show).toHaveBeenCalledTimes(1);
    expect([...screen.onScreen.keys()]).toEqual(['0.3.0']);
  });

  it('opens the app and counts as acknowledged when clicked', async () => {
    await updates.show(notice('0.3.0'));
    screen.onScreen.get('0.3.0')?.onOpen();
    expect(screen.host.open).toHaveBeenCalledTimes(1);
    expect(screen.saved.version).toBe('0.3.0');
  });

  it('announces a release again after a restart only until it is acknowledged', async () => {
    await updates.show(notice('0.3.0'));
    await new UpdateNotification(screen.host).show(notice('0.3.0'));
    expect(screen.host.show).toHaveBeenCalledTimes(2);

    screen.onScreen.get('0.3.0')?.onDismiss();
    // The handlers above belong to the second one; this is a third start.
    await new UpdateNotification(screen.host).show(notice('0.3.0'));
    expect(screen.host.show).toHaveBeenCalledTimes(2);
    expect(screen.host.open).not.toHaveBeenCalled();
  });

  it('replaces the notification when a newer release comes out', async () => {
    await updates.show(notice('0.3.0'));
    await updates.show(notice('0.3.1'));
    expect([...screen.onScreen.keys()]).toEqual(['0.3.1']);
    expect(screen.saved.version).toBe('');
  });

  it('does not take a notification it closed itself for an acknowledged one', async () => {
    await updates.show(notice('0.3.0'));
    updates.clear();
    expect(screen.onScreen.size).toBe(0);
    expect(screen.host.acknowledge).not.toHaveBeenCalled();
    await updates.show(notice('0.3.0'));
    expect([...screen.onScreen.keys()]).toEqual(['0.3.0']);
  });

  it('shows nothing when the release is gone before it could be shown', async () => {
    const showing = updates.show(notice('0.3.0'));
    updates.clear();
    await showing;
    expect(screen.host.show).not.toHaveBeenCalled();
  });
});
