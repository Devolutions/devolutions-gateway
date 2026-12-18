import { displaysCallback } from '@devolutions/iron-remote-desktop-vnc';
import { ToolbarSelect } from '@shared/components/floating-session-toolbar/models/floating-session-toolbar-config.model';

/** The Mac's displays and the one shown. */
export type ArdDisplays = Parameters<Parameters<typeof displaysCallback>[0]>[0];

/** The global screen, spanning every display of the Mac. */
const ArdAllDisplaysId = 0;

/** Display dropdown listing the Mac's displays with the shown one active; null with fewer than two displays. */
export function buildArdDisplaySelect(state: ArdDisplays, pending: boolean): ToolbarSelect | null {
  if (state.displays.length < 2) {
    return null;
  }

  // The global screen is listed beside the screens it spans.
  const allDisplaysLabel = state.displays.length === 3 ? 'Both displays' : 'All displays';
  let screenNumber = 0;
  return {
    ariaLabel: 'Display',
    enabled: !pending,
    options: state.displays.map((display) => ({
      id: String(display.id),
      label: display.id === ArdAllDisplaysId ? allDisplaysLabel : `Display ${++screenNumber}`,
      detail: `${display.width} × ${display.height}`,
      active: display.id === state.currentId,
    })),
  };
}
