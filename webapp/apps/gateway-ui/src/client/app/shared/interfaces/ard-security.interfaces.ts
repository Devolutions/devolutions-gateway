/** ARD security type as named by `iron-remote-desktop-vnc`. */
export type ArdSecurityType = 'standard' | 'legacy';

export const DefaultArdSecurityType: ArdSecurityType = 'standard';

export const ArdSecurityTypeLabels: Record<ArdSecurityType, string> = {
  standard: 'Standard',
  legacy: 'Legacy',
};

export const ArdSecurityTypeTooltips: Record<ArdSecurityType, string> = {
  standard: 'Requires a username and password. Supports session encryption.',
  legacy: 'Requires only a password. Does not support session encryption.',
};

export const ArdSecurityTypes = Object.keys(ArdSecurityTypeLabels) as ArdSecurityType[];
