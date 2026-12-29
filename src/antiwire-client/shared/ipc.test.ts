import { describe, expect, test } from 'bun:test';
import { COMMANDS, roleMayInvoke, type WindowRole } from './ipc';

const allowed = (role: WindowRole) => COMMANDS.filter((command) => roleMayInvoke(role, command));

describe('commands per window', () => {
  test('the main window may call everything', () => {
    expect(allowed('main')).toEqual([...COMMANDS]);
  });

  test('the packet inspector, which draws captured bytes, reaches no daemon data', () => {
    expect(allowed('inspector').sort()).toEqual([
      'close_window',
      'get_packet_inspector_packet',
      'get_packet_inspector_theme',
      'minimize_window',
    ]);
  });

  test('the application history reads one application and changes nothing', () => {
    expect(allowed('history').sort()).toEqual([
      'close_window',
      'get_app_icon',
      'get_application_history',
      'get_client_settings',
      'minimize_window',
    ]);
  });
});
