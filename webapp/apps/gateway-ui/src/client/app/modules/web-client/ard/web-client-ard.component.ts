import { Component, NgZone, OnDestroy, OnInit, Renderer2 } from '@angular/core';
import { DesktopWebClientBaseComponent } from '@shared/bases/desktop-web-client-base.component';
import { GatewayAlertMessageService } from '@shared/components/gateway-alert-message/gateway-alert-message.service';
import { ScreenScale } from '@shared/enums/screen-scale.enum';
import { IronARDConnectionParameters } from '@shared/interfaces/connection-params.interfaces';
import { ArdFormDataInput } from '@shared/interfaces/forms.interfaces';
import { DesktopSize } from '@shared/models/desktop-size';
import { UtilsService } from '@shared/services/utils.service';
import { DefaultArdPort, WebClientService } from '@shared/services/web-client.service';
import { WebSessionService } from '@shared/services/web-session.service';
import { MessageService } from 'primeng/api';
import { EMPTY, from, Observable, of, Subject } from 'rxjs';
import { catchError, debounceTime, map, switchMap, takeUntil, tap } from 'rxjs/operators';
import '@devolutions/iron-remote-desktop/iron-remote-desktop.js';
import {
  ardControlMode,
  ardControlStateCallback,
  ardCurtainFailedCallback,
  ardHideCurtain,
  ardOnlyInputEncryption,
  ardQualityMode,
  ardShowCurtain,
  ardTrackpadScroll,
  Backend,
  credentialsCallback,
  displaysCallback,
  dynamicResizingSupportedCallback,
  resolutionQuality,
  selectDisplay,
  setDevicePixelRatio,
  wheelSpeedFactor,
} from '@devolutions/iron-remote-desktop-vnc';
import { DVL_ARD_ICON, JET_ARD_URL } from '@gateway/app.constants';
import {
  ArdControlPending,
  ArdControlState,
  ArdCurtainFailure,
} from '@gateway/modules/web-client/ard/ard-control.model';
import { buildArdModeToggle, buildArdStatusBadges } from '@gateway/modules/web-client/ard/ard-control-toolbar';
import { ArdDisplays, buildArdDisplaySelect } from '@gateway/modules/web-client/ard/ard-display';
import { ArdTrackpadScroll } from '@gateway/modules/web-client/ard/ard-trackpad-scroll';
import { AnalyticService, ProtocolString } from '@gateway/shared/services/analytic.service';
import {
  ClipboardActionButton,
  ToolbarAction,
} from '@shared/components/floating-session-toolbar/models/floating-session-toolbar-action.model';
import {
  ScreenMode,
  ToolbarModeToggle,
  ToolbarSelect,
  ToolbarStatusBadge,
  WheelSpeedControl,
} from '@shared/components/floating-session-toolbar/models/floating-session-toolbar-config.model';
import { ArdControlMode, ArdControlModes, DefaultArdStartMode } from '@shared/interfaces/ard-control.interfaces';
import { ExtractedHostnamePort } from '@shared/services/utils/string.service';
import { v4 as uuidv4 } from 'uuid';

// At connect time the session falls back to Observe; a later request keeps the current mode.
const StartModeNotAllowedMessage = "That mode isn't allowed. You're observing.";
const ModeNotAllowedMessage = "That mode isn't allowed";
const ControlRevokedMessage = 'The remote user no longer allows control';
const ControlGrantedMessage = 'Control is available again';
const ArdControlRequestFailedMessage = 'The control request failed';
const ArdControlTimedOutMessage = "The Mac didn't respond";
type ArdResolutionQuality = Parameters<typeof resolutionQuality>[0];

const ResolutionQualityFailedMessage = "Couldn't switch the screen scaling";
const DisplaySwitchFailedMessage = "Couldn't switch the display";
const DisplaySwitchTimedOutMessage = "The Mac didn't switch the display";

// Re-enables the controls if the session never settles a mode, hide-curtain or display request.
// Showing the curtain has no timeout: a mode request would cancel it, and the session settles every curtain request
// it sends on the Mac's next screen report.
const ArdPendingTimeoutMs = 10_000;

// Each resize under scale to fit renegotiates the server scale factor, so a window drag sends only its final size.
const ViewportResizeDebounceMs = 100;

const Utf8Encoder = new TextEncoder();

const CurtainFailureMessages: Record<ArdCurtainFailure, string> = {
  'login-window': "Can't show the curtain while the Mac is at the login window",
  'lock-screen': "Can't show the curtain while the Mac is at its lock screen",
  'not-shown': "Can't show the curtain right now",
  'not-hidden': "Can't hide the curtain right now",
};

@Component({
  standalone: false,
  templateUrl: 'web-client-ard.component.html',
  styleUrls: ['web-client-ard.component.scss'],
  providers: [MessageService],
})
export class WebClientArdComponent
  extends DesktopWebClientBaseComponent<ArdFormDataInput>
  implements OnInit, OnDestroy
{
  backendRef = Backend;

  // ── Floating toolbar state ─────────────────────────────────────────────────
  wheelSpeed = 1;
  // sessionInfo / sessionInfoUrl / sessionInfoUsername / refreshSessionInfo() inherited from WebClientBaseComponent
  readonly wheelSpeedControl: WheelSpeedControl = {
    label: 'Wheel speed',
    min: 0.1,
    max: 3,
    step: 0.1,
  };
  // ──

  // ── ARD control state ─────────────────────────────────────────────────────
  // Kept here rather than in the toolbar because the first report arrives before the first frame,
  // while the toolbar only exists once the session is live.
  // UNTESTED: only onArdControlState() assigns ardControl, so the UI never shows a state the Mac didn't confirm.
  // Only a settling report or curtain failure (see ArdControlPending), a rejected invokeExtension, or the timeout
  // clears ardPending; clearing it earlier lets a mode request cancel a curtain in flight.
  ardControl: ArdControlState | undefined;
  ardPending: ArdControlPending | undefined;
  private ardPendingTimeout: ReturnType<typeof setTimeout> | undefined;
  // Read only while a mode request is in flight.
  private ardRequestedMode: ArdControlMode = DefaultArdStartMode;
  private ardStartMode: ArdControlMode = DefaultArdStartMode;

  // Toolbar views of the ARD control state, rebuilt by refreshArdToolbar().
  ardModeToggle: ToolbarModeToggle | null = null;
  ardStatusBadges: ToolbarStatusBadge[] = [];
  ardSessionActions: ToolbarAction[] = [];

  // ── ARD displays ──────────────────────────────────────────────────────────
  // UNTESTED: only onArdDisplays() assigns ardDisplays, so the toolbar shows a display active only once the Mac has
  // switched to it. Only a report that shows the requested display as current or no longer lists it, a rejected
  // invokeExtension, or the timeout clears ardDisplayPending; clearing it earlier lets a second request race the first.
  private ardDisplays: ArdDisplays | undefined;
  // The display requested and not yet reported as shown.
  private ardDisplayPending: number | undefined;
  private ardDisplayPendingTimeout: ReturnType<typeof setTimeout> | undefined;
  ardDisplaySelect: ToolbarSelect | null = null;
  // ──

  curtainDialogVisible = false;
  curtainMessage = '';
  // Set only by onCurtainMessageChange().
  curtainMessageTooLong = false;
  // The session ends on a longer message.
  readonly maxCurtainMessageBytes = 512;
  // ──

  // UNTESTED: must start at the package's default resolution quality, because setResolutionQuality() skips a switch to the current value.
  // A mismatch ignores the first Fit to screen or Full screen press; check the package default when updating it.
  private resolutionQuality: ArdResolutionQuality = 'scale-to-fit';
  private viewportResizeObserver: ResizeObserver | undefined;
  private readonly destroyWatch = new AbortController();

  private readonly trackpadScroll = new ArdTrackpadScroll((step) =>
    this.remoteClient?.invokeExtension(ardTrackpadScroll(step)),
  );

  constructor(
    protected renderer: Renderer2,
    protected utils: UtilsService,
    protected gatewayAlertMessageService: GatewayAlertMessageService,
    protected webSessionService: WebSessionService,
    private webClientService: WebClientService,
    protected analyticService: AnalyticService,
    private ngZone: NgZone,
  ) {
    super(renderer, webSessionService, gatewayAlertMessageService, analyticService);
  }

  ngOnInit(): void {
    this.webSessionIcon = DVL_ARD_ICON;
    this.refreshSessionInfo();

    super.ngOnInit();
  }

  ngOnDestroy(): void {
    clearTimeout(this.ardPendingTimeout);
    clearTimeout(this.ardDisplayPendingTimeout);
    this.viewportResizeObserver?.disconnect();
    this.destroyWatch.abort();
    this.trackpadScroll.dispose();
    super.ngOnDestroy();
  }

  // ── Floating toolbar handlers ─────────────────────────────────────────────
  onCursorCrosshairChange(enabled: boolean): void {
    if (enabled !== this.cursorOverrideActive) {
      this.toggleCursorKind();
    }
  }

  toggleCursorKind(): void {
    this.cursorOverrideActive = !this.cursorOverrideActive;
    this.applyCursorStyle();
  }

  // The session drops input while observing; the default cursor signals that.
  private applyCursorStyle(): void {
    if (!this.remoteClient) {
      return;
    }
    if (this.ardControl?.mode === 'observe') {
      this.remoteClient.setCursorStyleOverride('default');
    } else if (this.cursorOverrideActive) {
      this.remoteClient.setCursorStyleOverride('url("assets/images/crosshair.png") 7 7, default');
    } else {
      this.remoteClient.setCursorStyleOverride(null);
    }
  }

  onWheelSpeedChange(factor: number): void {
    this.setWheelSpeedFactor(factor);
  }

  private setWheelSpeedFactor(factor: number): void {
    this.wheelSpeed = factor;
    if (this.remoteClient) {
      this.remoteClient.invokeExtension(wheelSpeedFactor(factor));
    }
  }

  protected handleExitFullScreenEvent(): void {
    this.isFullScreenMode = false;

    this.scaleTo(ScreenScale.Fit);
  }

  handleScreenModeChange(mode: ScreenMode): void {
    // Actual size shows the Mac's screen at full size; fit and full screen fit it to the window.
    // The client scale changes only once the Mac's does, so the two stay in step.
    if (this.setResolutionQuality(mode === 'minimize' ? 'full-size' : 'scale-to-fit')) {
      super.handleScreenModeChange(mode);
    }
  }

  /** Returns false when the switch to `quality` could not be requested. */
  private setResolutionQuality(quality: ArdResolutionQuality): boolean {
    if (quality === this.resolutionQuality) {
      return true;
    }
    try {
      this.remoteClient.invokeExtension(resolutionQuality(quality));
      this.resolutionQuality = quality;
      return true;
    } catch (err) {
      this.webClientError(ResolutionQualityFailedMessage);
      console.error(err);
      return false;
    }
  }
  // ──

  // ── ARD display handlers ──────────────────────────────────────────────────
  onArdDisplayChange(id: string): void {
    const requested = this.ardDisplays?.displays.find((display) => String(display.id) === id);
    if (!requested || requested.id === this.ardDisplays?.currentId || this.ardDisplayPending !== undefined) {
      return;
    }
    this.setArdDisplayPending(requested.id);
    try {
      this.remoteClient.invokeExtension(selectDisplay(requested.id));
    } catch (err) {
      this.setArdDisplayPending(undefined);
      this.webClientError(DisplaySwitchFailedMessage);
      console.error(err);
    }
  }

  private onArdDisplays(displays: ArdDisplays): void {
    this.ardDisplays = displays;
    const pending = this.ardDisplayPending;
    // The session ignores a request for a display it no longer lists, so the display's removal settles the request.
    if (
      pending !== undefined &&
      (displays.currentId === pending || !displays.displays.some((display) => display.id === pending))
    ) {
      this.setArdDisplayPending(undefined);
      return;
    }
    this.refreshArdDisplaySelect();
  }

  private setArdDisplayPending(pending: number | undefined): void {
    clearTimeout(this.ardDisplayPendingTimeout);
    this.ardDisplayPending = pending;
    this.ardDisplayPendingTimeout =
      pending === undefined
        ? undefined
        : setTimeout(() => {
            this.setArdDisplayPending(undefined);
            this.webClientWarning(DisplaySwitchTimedOutMessage);
          }, ArdPendingTimeoutMs);
    this.refreshArdDisplaySelect();
  }

  private refreshArdDisplaySelect(): void {
    this.ardDisplaySelect = this.ardDisplays
      ? buildArdDisplaySelect(this.ardDisplays, this.ardDisplayPending !== undefined)
      : null;
  }
  // ──

  // ── ARD control handlers ──────────────────────────────────────────────────
  onArdModeChange(mode: string): void {
    const requested = ArdControlModes.find((known) => known === mode);
    if (!requested) {
      return;
    }
    this.ardRequestedMode = requested;
    // The session sends no input while observing, not even the end of a scroll.
    this.trackpadScroll.end();
    this.invokeArdControl('mode', ardControlMode(requested));
  }

  onCurtainMessageChange(message: string): void {
    this.curtainMessage = message;
    this.curtainMessageTooLong = Utf8Encoder.encode(message).length > this.maxCurtainMessageBytes;
  }

  openCurtainDialog(): void {
    this.onCurtainMessageChange('');
    this.curtainDialogVisible = true;
  }

  submitCurtain(): void {
    if (this.curtainMessageTooLong || this.ardPending) {
      return;
    }
    this.curtainDialogVisible = false;
    this.invokeArdControl('show-curtain', ardShowCurtain(this.curtainMessage));
  }

  private invokeArdControl(pending: ArdControlPending, extension: unknown): void {
    this.setArdPending(pending);
    try {
      this.remoteClient.invokeExtension(extension);
    } catch (err) {
      // The session reports no state change for a request it rejected outright.
      this.setArdPending(undefined);
      this.webClientError(ArdControlRequestFailedMessage);
      console.error(err);
    }
  }

  private setArdPending(pending: ArdControlPending | undefined): void {
    clearTimeout(this.ardPendingTimeout);
    this.ardPending = pending;
    this.ardPendingTimeout =
      pending && pending !== 'show-curtain'
        ? setTimeout(() => this.onArdPendingTimeout(), ArdPendingTimeoutMs)
        : undefined;
    this.refreshArdToolbar();
  }

  private onArdPendingTimeout(): void {
    this.setArdPending(undefined);
    this.webClientWarning(ArdControlTimedOutMessage);
  }

  private refreshArdToolbar(): void {
    const state = this.ardControl;
    if (!state) {
      return;
    }
    this.ardModeToggle = buildArdModeToggle(state, this.ardPending);
    this.ardStatusBadges = buildArdStatusBadges(state);

    if (!state.curtainOn && !state.curtainAvailable) {
      this.ardSessionActions = [];
      return;
    }
    const { curtainOn } = state;
    this.ardSessionActions = [
      {
        id: curtainOn ? 'ard-hide-curtain' : 'ard-show-curtain',
        label: curtainOn ? 'Hide curtain' : 'Show curtain',
        tooltip: curtainOn
          ? 'Remove the curtain from the Mac and return to the previous control mode.'
          : "Take exclusive control and cover the Mac's screen with a curtain for the person at the Mac.",
        icon: curtainOn ? 'dvl-icon dvl-icon-wayk-session-on' : 'dvl-icon dvl-icon-wayk-session-off',
        section: 'Screen',
        action: curtainOn
          ? () => this.invokeArdControl('hide-curtain', ardHideCurtain())
          : () => this.openCurtainDialog(),
        enabled: () => !this.ardPending,
      },
    ];
  }

  private isArdPendingSettled(pending: ArdControlPending, state: ArdControlState): boolean {
    switch (pending) {
      case 'mode': {
        // The request is only queued, so a server report handled before it may arrive first.
        const requested = this.ardRequestedMode;
        return state.mode === requested || !state.availableModes.includes(requested);
      }
      // A failure is reported through onArdCurtainFailed() instead.
      case 'show-curtain':
        return state.curtainOn;
      case 'hide-curtain':
        return !state.curtainOn;
    }
  }

  private onArdCurtainFailed(failure: ArdCurtainFailure): void {
    if (this.ardPending && this.ardPending !== 'mode') {
      this.setArdPending(undefined);
    }
    this.webClientWarning(CurtainFailureMessages[failure]);
  }

  private onArdControlState(state: ArdControlState): void {
    const previous = this.ardControl;
    const pending = this.ardPending;
    const settled = pending !== undefined && this.isArdPendingSettled(pending, state);
    this.ardControl = state;
    if (settled) {
      this.setArdPending(undefined);
    } else {
      this.refreshArdToolbar();
    }
    this.applyCursorStyle();
    if (!state.curtainAvailable || state.curtainOn) {
      this.curtainDialogVisible = false;
    }

    if (!previous) {
      if (state.mode !== this.ardStartMode) {
        this.webClientWarning(StartModeNotAllowedMessage);
      }
      return;
    }

    // curtainAvailable alone also flips when the displayed session changes, so only availableModes tells
    // whether the remote user revoked or granted control.
    const hadControl = previous.availableModes.some((mode) => mode !== 'observe');
    const hasControl = state.availableModes.some((mode) => mode !== 'observe');
    const revoked = hadControl && !hasControl && state.mode === 'observe';

    if (settled) {
      if (pending === 'mode' && state.mode !== this.ardRequestedMode) {
        this.webClientWarning(revoked ? ControlRevokedMessage : ModeNotAllowedMessage);
      }
      return;
    }

    // A curtain change from the Mac's side updates the toolbar silently.
    if (revoked) {
      this.webClientWarning(ControlRevokedMessage);
    } else if (!hadControl && hasControl) {
      this.gatewayAlertMessageService.addInfo(ControlGrantedMessage);
    }
  }

  protected setupClipboardHandling(autoClipboard?: boolean): void {
    super.setupClipboardHandling(autoClipboard);
    // The session drops clipboard in both directions while observing.
    this.clipboardActionButtons = this.clipboardActionButtons.map(
      (button): ClipboardActionButton => ({
        ...button,
        enabled: () => this.ardControl?.mode !== 'observe' && button.enabled(),
      }),
    );
  }
  // ──

  protected startConnectionProcess(): void {
    this.getFormData()
      .pipe(
        takeUntil(this.destroyed$),
        tap(() => this.setupClipboardHandling(this.formData.autoClipboard)),
        switchMap(() => this.fetchParameters(this.formData)),
        switchMap((params) => this.fetchTokens(params)),
        catchError((error) => {
          this.handleError(error.message);
          return EMPTY;
        }),
      )
      .subscribe((params) => {
        this.callConnect(params);
      });
  }

  private getFormData(): Observable<void> {
    return from(this.webSessionService.getWebSession(this.webSessionId)).pipe(
      map((currentWebSession) => {
        this.formData = currentWebSession.data as ArdFormDataInput;
        this.wheelSpeed = this.formData.wheelSpeedFactor ?? 1;
        this.refreshSessionInfo();
      }),
    );
  }

  private fetchParameters(formData: ArdFormDataInput): Observable<IronARDConnectionParameters> {
    const { hostname, ardQualityMode, wheelSpeedFactor = 1, ardOnlyInputEncryption, ardStartMode } = formData;
    const extractedData: ExtractedHostnamePort = this.utils.string.extractHostnameAndPort(hostname, DefaultArdPort);

    const sessionId: string = uuidv4();
    const gatewayAddress = this.getGatewayWebSocketUrl(JET_ARD_URL, sessionId);
    this.sessionInfoUrl = this.toUserFacingUrl(gatewayAddress);
    this.refreshSessionInfo();

    const connectionParameters: IronARDConnectionParameters = {
      host: extractedData.hostname,
      port: extractedData.port,
      gatewayAddress,
      ardQualityMode,
      ardStartMode,
      wheelSpeedFactor,
      sessionId,
      ardOnlyInputEncryption,
    };
    return of(connectionParameters);
  }

  private fetchTokens(params: IronARDConnectionParameters): Observable<IronARDConnectionParameters> {
    return this.webClientService.fetchArdToken(params);
  }

  protected callConnect(connectionParameters: IronARDConnectionParameters): void {
    const configBuilder = this.remoteClient
      .configBuilder()
      .withDestination(connectionParameters.host)
      .withProxyAddress(connectionParameters.gatewayAddress)
      .withAuthToken(connectionParameters.token)
      .withExtension(
        credentialsCallback((requirement) => this.promptCredentials(requirement, connectionParameters.host)),
      );

    // The session fits the first frame to the desktop size, then refits it on every resize.
    configBuilder.withDesktopSize(this.viewportSize());
    configBuilder.withExtension(setDevicePixelRatio(window.devicePixelRatio));
    configBuilder.withExtension(dynamicResizingSupportedCallback(() => this.followViewportResizes()));

    if (connectionParameters.ardQualityMode != null) {
      configBuilder.withExtension(ardQualityMode(connectionParameters.ardQualityMode));
    }

    configBuilder.withExtension(ardOnlyInputEncryption(connectionParameters.ardOnlyInputEncryption));
    configBuilder.withExtension(wheelSpeedFactor(connectionParameters.wheelSpeedFactor));

    this.ardStartMode = connectionParameters.ardStartMode;
    configBuilder.withExtension(ardControlMode(connectionParameters.ardStartMode));
    configBuilder.withExtension(ardControlStateCallback((state) => this.onArdControlState(state)));
    configBuilder.withExtension(ardCurtainFailedCallback((failure) => this.onArdCurtainFailed(failure)));
    configBuilder.withExtension(displaysCallback((displays) => this.onArdDisplays(displays)));

    const config = configBuilder.build();

    this.setKeyboardUnicodeMode(true);

    from(this.remoteClient.connect(config))
      .pipe(
        takeUntil(this.destroyed$),
        switchMap((newSessionInfo) => {
          this.handleSessionStarted();
          this.captureTrackpadScroll();
          return from(newSessionInfo.run());
        }),
      )
      .subscribe({
        next: (sessionTerminationInfo) => this.handleSessionTerminatedGracefully(sessionTerminationInfo),
        error: (err) => this.handleSessionTerminatedWithError(err),
      });
  }

  // The remote desktop element reduces a wheel event to a single axis without momentum, so trackpad scrolls are taken before it sees them.
  private captureTrackpadScroll(): void {
    // Outside the zone, because wheel events arrive at the display rate and change nothing Angular renders.
    this.ngZone.runOutsideAngular(() => {
      this.ironRemoteDesktopElement.nativeElement.addEventListener(
        'wheel',
        (event: WheelEvent) => {
          const isOverScreen = event.composedPath().some((target) => target instanceof HTMLCanvasElement);
          if (isOverScreen && this.trackpadScroll.handle(event)) {
            event.stopPropagation();
          }
        },
        { capture: true, passive: true, signal: this.destroyWatch.signal },
      );
    });
  }

  // UNTESTED: must stay in CSS pixels: the session converts the desktop size and each resize to device pixels, and the remote desktop element sizes its viewer from each resize.
  // In device pixels, the session would convert twice and fit the wrong area; check both uses when changing the units.
  private viewportSize(): DesktopSize {
    const element: HTMLElement = this.sessionsContainerElement.nativeElement;
    return { width: element.offsetWidth, height: element.offsetHeight };
  }

  private followViewportResizes(): void {
    // UNTESTED: the session can report resizing as supported after the component is destroyed, and this guard stops it from starting a watcher nothing stops.
    // Keep it when changing the teardown in ngOnDestroy().
    if (this.viewportResizeObserver || this.destroyWatch.signal.aborted) {
      return;
    }

    const resizes = new Subject<void>();
    resizes.pipe(debounceTime(ViewportResizeDebounceMs), takeUntil(this.destroyed$)).subscribe(() => {
      const { width, height } = this.viewportSize();
      this.remoteClient.resize(width, height);
    });

    this.viewportResizeObserver = new ResizeObserver(() => resizes.next());
    this.viewportResizeObserver.observe(this.sessionsContainerElement.nativeElement);

    // Moving the window to a screen with another pixel density keeps its CSS size but changes its device size.
    this.watchDevicePixelRatio(() => {
      this.remoteClient.invokeExtension(setDevicePixelRatio(window.devicePixelRatio));
      resizes.next();
    });
  }

  private watchDevicePixelRatio(onChange: () => void): void {
    window.matchMedia(`(resolution: ${window.devicePixelRatio}dppx)`).addEventListener(
      'change',
      () => {
        onChange();
        this.watchDevicePixelRatio(onChange);
      },
      { once: true, signal: this.destroyWatch.signal },
    );
  }

  protected getProtocol(): ProtocolString {
    return 'ARD';
  }
}
