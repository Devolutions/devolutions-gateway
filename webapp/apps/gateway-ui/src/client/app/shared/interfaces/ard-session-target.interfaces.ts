/** ARD session target as named by `iron-remote-desktop-vnc`. */
export type ArdSessionTarget = 'share' | 'separate';

export const DefaultArdSessionTarget: ArdSessionTarget = 'separate';

export const ArdSessionTargetLabels: Record<ArdSessionTarget, string> = {
  separate: 'Separate session',
  share: "Logged-in user's session",
};

/** Every target, in the order the session target dropdown shows them. */
export const ArdSessionTargets = Object.keys(ArdSessionTargetLabels) as ArdSessionTarget[];
