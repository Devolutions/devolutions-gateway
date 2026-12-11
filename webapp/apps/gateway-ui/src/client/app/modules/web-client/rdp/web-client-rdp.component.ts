import { Component, OnDestroy, OnInit, Renderer2 } from '@angular/core';
import {
  Backend,
  type Credentials,
  credentialsCallback,
  displayControl,
  preConnectionBlob,
  RdpFile,
} from '@devolutions/iron-remote-desktop-rdp';
import { DesktopWebClientBaseComponent } from '@shared/bases/desktop-web-client-base.component';
import { GatewayAlertMessageService } from '@shared/components/gateway-alert-message/gateway-alert-message.service';
import { ScreenScale } from '@shared/enums/screen-scale.enum';
import { ScreenSize } from '@shared/enums/screen-size.enum';
import { IronRDPConnectionParameters } from '@shared/interfaces/connection-params.interfaces';
import { RdpFormDataInput } from '@shared/interfaces/forms.interfaces';
import { DesktopSize } from '@shared/models/desktop-size';
import { ExtractedHostnamePort } from '@shared/services/utils/string.service';
import { UtilsService } from '@shared/services/utils.service';
import { DefaultRDPPort, WebClientService } from '@shared/services/web-client.service';
import { WebSessionService } from '@shared/services/web-session.service';
import { MessageService } from 'primeng/api';
import { debounceTime, EMPTY, firstValueFrom, from, noop, Observable, of, Subscription, throwError } from 'rxjs';
import { catchError, map, switchMap, takeUntil, tap } from 'rxjs/operators';
import '@devolutions/iron-remote-desktop/iron-remote-desktop.js';
import { ActivatedRoute } from '@angular/router';
import { type CredentialsRequirement, SessionTerminationInfo } from '@devolutions/iron-remote-desktop';
import { DVL_RDP_ICON, JET_RDP_URL } from '@gateway/app.constants';
import { AnalyticService, ProtocolString } from '@gateway/shared/services/analytic.service';
import { ComponentResizeObserverService } from '@shared/services/component-resize-observer.service';
import { NavigationService } from '@shared/services/navigation.service';

@Component({
  standalone: false,
  templateUrl: 'web-client-rdp.component.html',
  styleUrls: ['web-client-rdp.component.scss'],
  providers: [MessageService],
})
export class WebClientRdpComponent
  extends DesktopWebClientBaseComponent<RdpFormDataInput>
  implements OnInit, OnDestroy
{
  backendRef = Backend;
  rdpConfig: string | null;

  // ── Floating toolbar state ─────────────────────────────────────────────────
  useUnicodeKeyboard = false;
  dynamicResizeSupported = false;
  dynamicResizeEnabled = false;
  // sessionInfo / sessionInfoUrl / sessionInfoUsername / refreshSessionInfo() inherited from WebClientBaseComponent
  // ──

  private componentResizeObserverDisconnect?: () => void;
  private dynamicComponentResizeSubscription?: Subscription;

  constructor(
    protected renderer: Renderer2,
    protected utils: UtilsService,
    private activatedRoute: ActivatedRoute,
    private navigation: NavigationService,
    protected gatewayAlertMessageService: GatewayAlertMessageService,
    protected webSessionService: WebSessionService,
    private webClientService: WebClientService,
    private componentResizeService: ComponentResizeObserverService,
    protected analyticService: AnalyticService,
  ) {
    super(renderer, webSessionService, gatewayAlertMessageService, analyticService);
  }

  ngOnInit(): void {
    this.webSessionIcon = DVL_RDP_ICON;
    this.refreshSessionInfo();
    this.setRdpConfig();
    // Navigate to /session route to clear query params.
    this.navigation.navigateToNewSession().then(noop);

    super.ngOnInit();
  }

  ngOnDestroy(): void {
    this.dynamicComponentResizeSubscription?.unsubscribe();
    this.componentResizeObserverDisconnect?.();
    super.ngOnDestroy();
  }

  private setRdpConfig(): void {
    const queryParams = this.activatedRoute.snapshot.queryParams;
    this.rdpConfig = queryParams.config ?? null;
  }

  // ── Floating toolbar handlers ─────────────────────────────────────────────
  onDynamicResizeChange(enabled: boolean): void {
    if (enabled !== this.dynamicResizeEnabled) {
      this.toggleDynamicResize();
    }
  }

  onCursorCrosshairChange(enabled: boolean): void {
    // cursorCrosshair (toolbar) === cursorOverrideActive (RDP): both true = crosshair on
    if (enabled !== this.cursorOverrideActive) {
      this.toggleCursorKind();
    }
  }

  private toggleDynamicResize(): void {
    const RESIZE_DEBOUNCE_TIME = 100;

    this.dynamicResizeEnabled = !this.dynamicResizeEnabled;

    if (this.dynamicResizeEnabled) {
      this.componentResizeObserverDisconnect = this.componentResizeService.observe(
        this.sessionsContainerElement.nativeElement,
      );

      this.dynamicComponentResizeSubscription = this.componentResizeService.resize$
        .pipe(debounceTime(RESIZE_DEBOUNCE_TIME))
        .subscribe(({ width, height }) => {
          this.remoteClient.resize(width, height);
        });
    } else {
      this.dynamicComponentResizeSubscription?.unsubscribe();
      this.componentResizeObserverDisconnect?.();
    }
  }

  protected handleExitFullScreenEvent(): void {
    this.isFullScreenMode = false;

    this.scaleTo(ScreenScale.Fit);
  }
  // ──

  protected startConnectionProcess(): void {
    let parameters: Observable<IronRDPConnectionParameters>;
    if (this.rdpConfig) {
      this.setupClipboardHandling();
      parameters = this.parseRdpConfig(this.rdpConfig);
    } else {
      parameters = this.getFormData().pipe(
        tap(() => this.setupClipboardHandling(this.formData.autoClipboard)),
        // UNTESTED: nothing slow may run between the click on Connect and this step, because browsers refuse full screen a few seconds after a click.
        // When adding a step before it, check that the FullScreen screen size still opens in full screen.
        switchMap(() => (this.formData.screenSize === ScreenSize.FullScreen ? this.enterFullScreen() : of(undefined))),
        switchMap(() => this.fetchParameters(this.formData)),
      );
    }

    parameters
      .pipe(
        takeUntil(this.destroyed$),
        switchMap((params) => this.webClientService.fetchRdpToken(params)),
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
        this.formData = currentWebSession.data as RdpFormDataInput;
      }),
    );
  }

  private fetchParameters(formData: RdpFormDataInput): Observable<IronRDPConnectionParameters> {
    const { hostname, enableDisplayControl, preConnectionBlob, kdcUrl } = formData;

    const extractedHostData: ExtractedHostnamePort = this.utils.string.extractHostnameAndPort(hostname, DefaultRDPPort);
    const gatewayAddress = this.getGatewayWebSocketUrl(JET_RDP_URL);
    this.sessionInfoUrl = this.toUserFacingUrl(gatewayAddress);
    this.refreshSessionInfo();

    const desktopScreenSize: DesktopSize =
      this.webClientService.getDesktopSize(this.formData) ?? this.sessionAreaSize();

    const connectionParameters: IronRDPConnectionParameters = {
      host: extractedHostData.hostname,
      port: extractedHostData.port,
      gatewayAddress: gatewayAddress,
      screenSize: desktopScreenSize,
      enableDisplayControl,
      preConnectionBlob,
      kdcUrl: this.utils.string.ensurePort(kdcUrl, ':88'),
    };
    return of(connectionParameters);
  }

  private parseRdpConfig(config: string): Observable<IronRDPConnectionParameters> {
    const rdpFile = new RdpFile();
    rdpFile.parse(atob(config));

    const host = rdpFile.getStr('full address');
    const port = rdpFile.getInt('server port');
    const username = rdpFile.getStr('username');
    const password = rdpFile.getStr('ClearTextPassword');
    const kdcProxyUrl = rdpFile.getStr('kdcproxyurl');

    if (host === undefined) {
      return throwError(() => new Error('Invalid configuration: `host` is not provided'));
    }

    if (username === undefined) {
      return throwError(() => new Error('Invalid configuration: `username` is not provided'));
    }

    if (password === undefined) {
      return throwError(() => new Error('Invalid configuration: `ClearTextPassword` is not provided'));
    }

    this.sessionInfoUrl = this.toUserFacingUrl(this.getWebSocketUrl());
    this.refreshSessionInfo();

    // TODO: Parse `DesktopSize` from config.
    const screenSize: DesktopSize = this.webSessionService.getWebSessionScreenSizeSnapshot();

    const connectionParameters: IronRDPConnectionParameters = {
      credentials: { username, password },
      host,
      port,
      gatewayAddress: this.getWebSocketUrl(),
      screenSize,
      kdcProxyUrl,
      // TODO: Parse from config.
      enableDisplayControl: true,
    };

    return of(connectionParameters);
  }

  /**
   * Returns the credentials to log on with, asking the user unless the `.rdp` file supplied them.
   * With a KDC URL, the KDC token is fetched here: the gateway issues it for one realm, which is known only once the user has entered the domain.
   */
  private async logonCredentials(
    params: IronRDPConnectionParameters,
    requirement: CredentialsRequirement,
  ): Promise<Credentials> {
    const entered = params.credentials ?? (await this.promptCredentials(requirement, params.host));
    const { username, domain } = this.utils.string.extractDomain(entered.username ?? '');
    this.sessionInfoUsername = username;
    this.refreshSessionInfo();

    // An `.rdp` file names its KDC proxy URL; the form names a KDC, for which the gateway issues one.
    let kdcProxyUrl = params.kdcProxyUrl;
    if (params.kdcUrl) {
      try {
        const withKdcToken = await firstValueFrom(
          this.webClientService
            .fetchKdcToken({ ...params, domain })
            .pipe(switchMap((updated) => this.webClientService.generateKdcProxyUrl(updated))),
        );
        kdcProxyUrl = withKdcToken.kdcProxyUrl;
      } catch (error: unknown) {
        // The request fails with an `HttpErrorResponse`, which is not an `Error`, so the RDP client would report only its type.
        const reason =
          typeof error === 'object' && error !== null && 'message' in error ? String(error.message) : String(error);
        throw new Error(`Failed to fetch KDC token: ${reason}`);
      }
    }

    return { username, password: entered.password ?? '', domain: domain || undefined, kdcProxyUrl };
  }

  private getWebSocketUrl(): string {
    const gatewayHttpAddress: URL = new URL(JET_RDP_URL, window.location.href);
    return gatewayHttpAddress.toString().replace('http', 'ws');
  }

  protected callConnect(connectionParameters: IronRDPConnectionParameters): void {
    const configBuilder = this.remoteClient
      .configBuilder()
      .withDestination(connectionParameters.host)
      .withProxyAddress(connectionParameters.gatewayAddress)
      .withAuthToken(connectionParameters.token)
      .withExtension(credentialsCallback((requirement) => this.logonCredentials(connectionParameters, requirement)));

    if (connectionParameters.screenSize != null) {
      configBuilder.withDesktopSize(connectionParameters.screenSize);
    }

    if (connectionParameters.enableDisplayControl) {
      configBuilder.withExtension(displayControl(true));
      this.dynamicResizeSupported = true;
    }

    if (connectionParameters.preConnectionBlob != null) {
      configBuilder.withExtension(preConnectionBlob(connectionParameters.preConnectionBlob));
    }

    const config = configBuilder.build();

    // Guard against synchronous throws from the underlying WASM library before
    // the promise is even returned (observed in some auth-failure edge cases).
    let connectPromise: Promise<unknown>;
    try {
      connectPromise = this.remoteClient.connect(config);
    } catch (syncErr) {
      this.handleSessionTerminatedWithError(syncErr);
      return;
    }

    from(connectPromise)
      .pipe(
        takeUntil(this.destroyed$),
        switchMap((newSessionInfo) => {
          this.handleSessionStarted();
          return from((newSessionInfo as { run(): Promise<unknown> }).run());
        }),
      )
      .subscribe({
        next: (sessionTerminationInfo) =>
          this.handleSessionTerminatedGracefully(sessionTerminationInfo as SessionTerminationInfo),
        error: (err) => this.handleSessionTerminatedWithError(err),
      });
  }

  protected getProtocol(): ProtocolString {
    return 'RDP';
  }
}
