/** WebSocket subprotocol a recorder offers so that Devolutions Gateway sends it push events. */
export const PUSH_PROTOCOL_V2 = 'jrec-push.v2';

/** The number of viewers that stream the recording live, sent when the push connects and whenever it changes. */
export interface ViewersPushEvent {
  kind: 'viewers';
  count: number;
}

/** One thing Devolutions Gateway tells the recorder about its recording. */
export type PushEvent = ViewersPushEvent;

/**
 * Called with each push event Devolutions Gateway sends.
 *
 * A recorder offers `jrec-push.v2` only when its host passes this handler. A browser fails the WebSocket handshake
 * when the server does not select an offered subprotocol, and a Gateway from before push events selects none, so
 * pass the handler only for a Gateway that has them.
 */
export type PushEventHandler = (event: PushEvent) => void;

/** The subprotocols to offer on the push WebSocket: `jrec-push.v2` when the host listens for push events. */
export function pushProtocols(handler: PushEventHandler | undefined): string[] {
  return handler ? [PUSH_PROTOCOL_V2] : [];
}

/** Reads one WebSocket message as a push event, or `null` when it is not one this recorder knows. */
export function parsePushEvent(data: unknown): PushEvent | null {
  let text: string;
  if (typeof data === 'string') {
    text = data;
  } else if (data instanceof ArrayBuffer) {
    text = new TextDecoder().decode(data);
  } else {
    return null;
  }

  let event: unknown;
  try {
    event = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof event !== 'object' || event === null) {
    return null;
  }

  const { kind, count } = event as { kind?: unknown; count?: unknown };
  // Gateway adds kinds without a new subprotocol, so an unknown one is skipped rather than reported.
  if (kind === 'viewers' && typeof count === 'number' && Number.isInteger(count) && count >= 0) {
    return { kind, count };
  }
  return null;
}

/** Hands a WebSocket message to the host's handler when it is a push event. */
export function dispatchPushEvent(handler: PushEventHandler | undefined, data: unknown): void {
  if (!handler) {
    return;
  }
  const event = parsePushEvent(data);
  if (!event) {
    return;
  }
  try {
    handler(event);
  } catch (e) {
    console.warn('[web-recorder] onPushEvent hook threw:', e);
  }
}
