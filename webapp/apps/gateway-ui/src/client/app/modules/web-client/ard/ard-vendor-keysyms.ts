import type { ardVendorKeysym } from '@devolutions/iron-remote-desktop-vnc';
import type { ToolbarAction } from '@shared/components/floating-session-toolbar/models/floating-session-toolbar-action.model';

export type ArdVendorKeysym = Parameters<typeof ardVendorKeysym>[0];

// Display order of the keysym actions in the toolbar.
const ArdVendorKeysyms: ArdVendorKeysym[] = ['apps', 'show-desktop', 'mission-control', 'app-windows'];

const ArdVendorKeysymActions: Record<ArdVendorKeysym, Pick<ToolbarAction, 'label' | 'icon'>> = {
  apps: {
    label: 'Apps',
    icon: 'dvl-icon dvl-icon-apps',
  },
  'show-desktop': {
    label: 'Show Desktop',
    icon: 'dvl-icon dvl-icon-screen',
  },
  'mission-control': {
    label: 'Mission Control',
    icon: 'dvl-icon dvl-icon-splitview',
  },
  'app-windows': {
    label: 'Application Windows',
    icon: 'dvl-icon dvl-icon-monitor-session',
  },
};

export function buildArdVendorKeyActions(
  available: ArdVendorKeysym[],
  invoke: (keysym: ArdVendorKeysym) => void,
  enabled: () => boolean,
): ToolbarAction[] {
  return ArdVendorKeysyms.filter((keysym) => available.includes(keysym)).map((keysym) => ({
    id: `ard-key-${keysym}`,
    ...ArdVendorKeysymActions[keysym],
    tooltip: ArdVendorKeysymActions[keysym].label,
    action: () => invoke(keysym),
    enabled,
  }));
}
