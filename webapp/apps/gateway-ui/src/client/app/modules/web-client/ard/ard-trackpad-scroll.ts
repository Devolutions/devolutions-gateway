export interface ArdTrackpadScrollStep {
  deltaX: number;
  deltaY: number;
  phase: 'started' | 'moved' | 'ended';
  momentum: boolean;
}

// Not in the TypeScript DOM library: `momentum` is missing from Safari and Firefox, and `wheelDeltaX/Y` are deprecated.
type TrackpadWheelEvent = WheelEvent & { momentum?: boolean; wheelDeltaX?: number; wheelDeltaY?: number };

// Browsers report no event when the fingers lift or the momentum stops, so a pause ends the scroll.
// Shorter pauses occur within one slow scroll.
const ScrollEndDelayMs = 150;

const WheelNotch = 120;

/**
 * Whether the event comes from a trackpad, judged by how the browser derives `wheelDelta` from its device.
 *
 * An event that matches no trackpad counts as a mouse wheel.
 */
// UNTESTED: browsers do not name the device, so these rules follow the Chromium, WebKit and Firefox sources.
// A wrong rule scrolls a mouse wheel by pixels, or a trackpad by lines without phases.
// Check a trackpad and a notched mouse in each browser, at 100% and 110% zoom, when changing this.
// A notched mouse in Firefox on macOS is known to pass for a trackpad, because Firefox reports both alike.
function isTrackpad(event: TrackpadWheelEvent, deltaX: number, deltaY: number): boolean {
  if (event.momentum) {
    return true;
  }
  const isVertical = Math.abs(deltaY) >= Math.abs(deltaX);
  const pixels = Math.abs(isVertical ? deltaY : deltaX);
  const wheelDelta = Math.abs((isVertical ? event.wheelDeltaY : event.wheelDeltaX) ?? 0);
  // `wheelDelta` is truncated to an integer.
  const isPixelsTimes = (ratio: number) => Math.abs(pixels * ratio - wheelDelta) < 1;

  // Chrome on Windows and Linux. A mouse differs on Windows, but on Linux only its whole notches tell it apart.
  if (isPixelsTimes(1)) {
    return !isWholeNotches(wheelDelta);
  }
  // Every browser on macOS, and Firefox. A mouse notch on macOS is a multiple of 0.1 lines in 16.16 fixed point, at 40
  // pixels per line, which leaves a tiny fraction such as 4.000244 pixels.
  const fraction = Math.abs(pixels - Math.round(pixels));
  return isPixelsTimes(3) && !(1e-5 < fraction && fraction < 1e-2);
}

function isWholeNotches(wheelDelta: number): boolean {
  // Chrome divides `wheelDelta` by the page zoom, which `devicePixelRatio` multiplies by a display scale of usually 1 or 2.
  return [1, window.devicePixelRatio, window.devicePixelRatio / 2].some((zoom) => {
    const notches = Math.round((wheelDelta * zoom) / WheelNotch);
    return notches > 0 && Math.abs((notches * WheelNotch) / zoom - wheelDelta) < 1;
  });
}

/**
 * Turns a trackpad's wheel events into scrolls with a start and an end, and their momentum into a separate scroll.
 *
 * Without `WheelEvent.momentum`, the momentum is part of the scroll.
 */
// UNTESTED: every scroll sent as started must be sent as ended, before its momentum or another scroll starts.
// Otherwise the Mac keeps a gesture open.
// Check a fling, a scroll that interrupts it, and a slow scroll when changing this.
export class ArdTrackpadScroll {
  // The momentum flag of the scroll in progress.
  private active: boolean | undefined;
  private endTimer: ReturnType<typeof setTimeout> | undefined;
  private lastMouseWheelTime = Number.NEGATIVE_INFINITY;

  constructor(private readonly send: (step: ArdTrackpadScrollStep) => void) {}

  /** Returns false for an event that is not a trackpad scroll. */
  handle(event: TrackpadWheelEvent): boolean {
    // UNTESTED: the deltas must be read before `deltaMode`, as the remote desktop element does.
    // Otherwise Firefox reports mouse wheel deltas in lines to every listener, which changes the mouse wheel speed.
    // Check a mouse wheel in Firefox when changing this.
    const { deltaX, deltaY } = event;
    // Browsers report a pinch as a wheel event with Ctrl pressed.
    if (event.ctrlKey || event.deltaMode !== WheelEvent.DOM_DELTA_PIXEL) {
      this.end();
      return false;
    }
    // Only the first event of a scroll decides, because a later one can match the other device by coincidence.
    if (this.active === undefined) {
      const isMouseScrolling = !event.momentum && event.timeStamp - this.lastMouseWheelTime < ScrollEndDelayMs;
      if (isMouseScrolling || !isTrackpad(event, deltaX, deltaY)) {
        this.lastMouseWheelTime = event.timeStamp;
        return false;
      }
    }

    const momentum = event.momentum === true;
    if (this.active !== momentum) {
      this.sendEnd();
    }
    // The state changes only after `send`, which throws when the session cannot take the step.
    this.send({ deltaX, deltaY, phase: this.active === undefined ? 'started' : 'moved', momentum });
    this.active = momentum;
    this.scheduleEnd();
    return true;
  }

  /** Ends the scroll in progress, if any, and retries later while the session cannot take the end. */
  end(): void {
    try {
      this.sendEnd();
    } catch {
      this.scheduleEnd();
    }
  }

  /** Drops the scroll in progress without sending its end. */
  dispose(): void {
    clearTimeout(this.endTimer);
    this.active = undefined;
  }

  private sendEnd(): void {
    if (this.active === undefined) {
      return;
    }
    this.send({ deltaX: 0, deltaY: 0, phase: 'ended', momentum: this.active });
    this.dispose();
  }

  private scheduleEnd(): void {
    clearTimeout(this.endTimer);
    this.endTimer = setTimeout(() => this.end(), ScrollEndDelayMs);
  }
}
