import {
  ChangeDetectorRef,
  Component,
  ElementRef,
  EventEmitter,
  Input,
  OnChanges,
  OnInit,
  Output,
  SimpleChanges,
  ViewChild,
} from '@angular/core';
import { FormBuilder, FormGroup, Validators } from '@angular/forms';
import { NetScanEntry, NetScanService } from '@gateway/shared/services/net-scan.services';
import { GatewayAlertMessageService } from '@shared/components/gateway-alert-message/gateway-alert-message.service';
import { ScreenSize } from '@shared/enums/screen-size.enum';
import { Protocol, WebClientProtocol } from '@shared/enums/web-client-protocol.enum';
import { AutoCompleteInput, HostnameObject } from '@shared/interfaces/forms.interfaces';
import { SelectItemWithTooltip } from '@shared/interfaces/select-item-tooltip.interface';
import { ComponentStatus } from '@shared/models/component-status.model';
import { BaseSessionComponent, SessionType, WebSession } from '@shared/models/web-session.model';
import { StorageService } from '@shared/services/utils/storage.service';
import { UtilsService } from '@shared/services/utils.service';
import { DefaultLdapPort, DefaultLdapsPort } from '@shared/services/web-client.service';
import { WebFormService } from '@shared/services/web-form.service';
import { WebSessionService } from '@shared/services/web-session.service';
import type { ToastMessageOptions } from 'primeng/api';
import { AutoComplete } from 'primeng/autocomplete';
import { EMPTY, forkJoin, from, Observable, of } from 'rxjs';
import { catchError, startWith, switchMap, takeUntil } from 'rxjs/operators';

const FullScreenRefusedMessage =
  'Your browser refused full screen. Use the Full screen button in the session toolbar instead.';

@Component({
  standalone: false,
  selector: 'web-client-form',
  templateUrl: 'web-client-form.component.html',
  styleUrls: ['web-client-form.component.scss'],
})
export class WebClientFormComponent extends BaseSessionComponent implements OnInit, OnChanges {
  @Input() isFormExists = false;
  @Input() webSessionId: string | undefined;
  @Input() sessionsContainerElement: ElementRef;
  @Input() inputFormData;
  @Input() sessionTerminationMessage: ToastMessageOptions;

  @Output() componentStatus: EventEmitter<ComponentStatus> = new EventEmitter<ComponentStatus>();
  @Output() sizeChange: EventEmitter<void> = new EventEmitter<void>();

  @ViewChild(AutoComplete) hostnameAutoComplete?: AutoComplete;

  connectSessionForm: FormGroup = this.fb.group({});

  protocolOptions: SelectItemWithTooltip[];
  protocolSelectedTooltip = '';

  messages: ToastMessageOptions[] = [];

  hostnames: HostnameObject[] = [];
  filteredHostnames: HostnameObject[] = [];

  formData: unknown;

  private enteringFullScreen = false;

  private readonly hostnameLabels: Partial<Record<Protocol, string>> = {
    [Protocol.ActiveDirectory]: 'Domain Controller',
  };

  constructor(
    private fb: FormBuilder,
    private formService: WebFormService,
    protected webSessionService: WebSessionService,
    private storageService: StorageService,
    private netscanService: NetScanService,
    protected utils: UtilsService,
    private gatewayAlertMessageService: GatewayAlertMessageService,
    private cdr: ChangeDetectorRef,
  ) {
    super();
  }

  ngOnInit(): void {
    this.initializeFormAndOptions();
    this.subscribeToNetscanFillEvent();

    // When created dynamically (via DynamicTabComponent.swapToForm), Angular
    // does not call ngOnChanges for programmatically-set inputs, so we
    // display the termination message here if one was already provided.
    if (this.sessionTerminationMessage) {
      this.displayMessage();
    }
  }

  ngOnChanges(changes: SimpleChanges): void {
    if (changes.sessionTerminationMessage && this.sessionTerminationMessage) {
      this.displayMessage();
    }
  }

  onConnectSession(): void {
    this.closeHostnameSuggestions();

    // UNTESTED: full screen must be requested here, before anything slow, because browsers refuse it a few seconds after a click.
    // When adding a step before it, check that the FullScreen screen size still opens in full screen.
    const fullScreen = this.connectSessionForm.value.screenSize === ScreenSize.FullScreen;

    (fullScreen ? from(this.enterFullScreen()) : of(undefined))
      .pipe(
        switchMap(() =>
          this.webSessionService.createWebSession(
            this.connectSessionForm,
            this.getSelectedProtocol(),
            this.formService.getExtraSessionParameter(),
          ),
        ),
        takeUntil(this.destroyed$),
        switchMap((webSession) => this.manageWebSessionSubject(webSession)),
        catchError((error) => {
          console.error('Failed to process web session:', error);
          return EMPTY;
        }),
      )
      .subscribe((webSession) => {
        this.addHostnameToStorage(webSession?.data?.hostname);
      });
  }

  private async enterFullScreen(): Promise<void> {
    this.enteringFullScreen = true;
    try {
      await this.sessionsContainerElement.nativeElement.requestFullscreen();
    } catch (error) {
      console.error('Failed to enter full screen:', error);
      this.gatewayAlertMessageService.addWarning(FullScreenRefusedMessage);
    } finally {
      this.enteringFullScreen = false;
    }
  }

  isHostnamesExists(): boolean {
    return this.hostnames?.length > 0;
  }

  /**
   * Cancels the hostname suggestion lookup scheduled by the last keystroke and closes the panel.
   *
   * Pressing Enter connects right away, but the autocomplete search is debounced.
   * Without this, the pending search resolves after the form tab is hidden and opens the
   * suggestion panel over the new session, positioned in the top-left corner because the
   * overlay is aligned against an input that no longer has a layout box.
   */
  private closeHostnameSuggestions(): void {
    const autoComplete = this.hostnameAutoComplete;
    if (!autoComplete) {
      return;
    }

    clearTimeout(autoComplete.searchTimeout);
    autoComplete.searchTimeout = undefined;
    autoComplete.loading = false;
    autoComplete.hide();
  }

  filterHostname(event): void {
    const query = event.query.toLowerCase();

    Promise.resolve().then(() => {
      this.filteredHostnames =
        this.hostnames?.filter((hostnameObj) => hostnameObj.hostname.toLowerCase().startsWith(query)) || [];
    });
  }

  private subscribeToProtocolChanges(): void {
    const protocolControl = this.connectSessionForm.get('protocol');
    if (!protocolControl) {
      return;
    }

    protocolControl.valueChanges
      .pipe(startWith(protocolControl.value as Protocol), takeUntil(this.destroyed$))
      .subscribe({
        next: (protocol) => {
          const exceptions: string[] = ['protocol', 'autoComplete', 'hostname', 'authMode'];
          for (const key of Object.keys(this.connectSessionForm.controls)) {
            if (!exceptions.includes(key)) {
              this.connectSessionForm.get(key)?.disable();
            }
          }

          this.updateProtocolTooltip(protocol);
          this.formService.detectFormChanges(this.cdr);
        },
        error: (error) => console.error('Error subscribing to protocol changes:', error),
      });
  }

  private initializeFormAndOptions(): void {
    this.buildFormGroup(this.inputFormData)
      .pipe(
        takeUntil(this.destroyed$),
        switchMap((formGroup: FormGroup<unknown>) => {
          this.connectSessionForm = formGroup;

          return forkJoin({
            protocolOptions: this.formService.getProtocolOptions(),
            hostnames: this.getHostnames(),
          });
        }),
        catchError((error) => {
          console.error('Initialization failed', error);
          return of({ protocolOptions: [], hostnames: [] });
        }),
      )
      .subscribe({
        next: ({ protocolOptions, hostnames }) => {
          this.protocolOptions = protocolOptions;
          this.hostnames = hostnames ?? [];

          this.subscribeToProtocolChanges();
          this.updateProtocolTooltip();
        },
        error: (error) => console.error('Error fetching dropdown options', error),
      });
  }

  private buildFormGroup(inputFormData?): Observable<FormGroup> {
    const formControls = {
      protocol: [inputFormData?.protocol || 0, Validators.required],
      autoComplete: [inputFormData?.autoComplete || '', Validators.required],
      hostname: [inputFormData?.autoComplete || ''],
    };

    const formGroup = this.fb.group(formControls);
    return of(formGroup);
  }

  private getHostnames(): Observable<HostnameObject[]> {
    return of(this.storageService.getItem<AutoCompleteInput[]>('hostnames'));
  }

  private isHostnameInArray(hostname: string, array: AutoCompleteInput[] = []): boolean {
    return array.some((obj) => obj.hostname === hostname);
  }

  private processHostnameInput(input: string | AutoCompleteInput): AutoCompleteInput {
    return typeof input === 'string' ? { hostname: input } : input;
  }

  private addHostnameToStorage(hostname: string): void {
    try {
      if (!hostname) {
        return;
      }

      const hostnameObj: AutoCompleteInput = this.processHostnameInput(hostname);
      const hostnames: AutoCompleteInput[] = this.storageService.getItem<AutoCompleteInput[]>('hostnames') ?? [];

      if (!this.isHostnameInArray(hostnameObj.hostname, hostnames)) {
        hostnames.push(hostnameObj);
        this.storageService.setItem('hostnames', hostnames);
        this.populateHostnameList();
      }
    } catch (e) {
      console.error(e);
    }
  }

  private populateHostnameList(): Observable<void> {
    this.hostnames = this.storageService.getItem<AutoCompleteInput[]>('hostnames') ?? [];
    return of(undefined);
  }

  private updateProtocolTooltip(value?): void {
    let protocolValue = value;
    if (!protocolValue && this.protocolOptions.length > 0) {
      protocolValue = this.protocolOptions[0].value;
    }
    const selectedItem: SelectItemWithTooltip = this.protocolOptions.find((item) => item.value === protocolValue);
    this.protocolSelectedTooltip = selectedItem ? selectedItem.tooltipText : '';
  }

  private manageWebSessionSubject(webSession: WebSession<SessionType>) {
    if (this.isFormExists) {
      webSession.id = this.webSessionId;
      this.webSessionService.updateSession(webSession);
    } else {
      this.webSessionService.addSession(webSession);
    }
    return of(webSession);
  }

  isSelectedProtocolRdp(): boolean {
    return WebClientProtocol.isProtocolRdp(this.getSelectedProtocol());
  }

  isSelectedProtocolSsh(): boolean {
    return WebClientProtocol.isProtocolSsh(this.getSelectedProtocol());
  }

  isSelectedProtocolVnc(): boolean {
    return WebClientProtocol.isProtocolVnc(this.getSelectedProtocol());
  }

  isSelectedProtocolArd(): boolean {
    return WebClientProtocol.isProtocolArd(this.getSelectedProtocol());
  }

  isSelectedProtocolActiveDirectory(): boolean {
    return WebClientProtocol.isProtocolActiveDirectory(this.getSelectedProtocol());
  }

  getHostnameLabel(): string {
    return this.hostnameLabels[this.getSelectedProtocol()] ?? 'Hostname';
  }

  private addMessages(newMessages: ToastMessageOptions[]): void {
    const areThereNewMessages: boolean = newMessages.some(
      (newMsg) =>
        !this.messages.some(
          (existingMsg) => existingMsg.summary === newMsg.summary && existingMsg.detail === newMsg.detail,
        ),
    );

    if (areThereNewMessages) {
      this.messages = [...this.messages, ...newMessages];
    }
  }

  private getSelectedProtocol(): Protocol {
    return this.connectSessionForm.get('protocol').value;
  }

  private displayMessage(): void {
    if (this.sessionTerminationMessage.summary) {
      this.sessionTerminationMessage.summary = this.utils.string.replaceNewlinesWithBR(
        this.sessionTerminationMessage.summary,
      );
    }
    if (this.sessionTerminationMessage.detail) {
      this.sessionTerminationMessage.detail = this.utils.string.replaceNewlinesWithBR(
        this.sessionTerminationMessage.detail,
      );
    }

    setTimeout(() => {
      this.addMessages([this.sessionTerminationMessage]);
    }, 500);
  }

  canConnect(): boolean {
    return !this.enteringFullScreen && this.formService.canConnect(this.connectSessionForm);
  }

  subscribeToNetscanFillEvent(): void {
    this.netscanService.onServiceSelected().subscribe((entry: NetScanEntry) => {
      this.connectSessionForm.get('hostname')?.setValue(entry.ip);
      this.connectSessionForm.get('autoComplete')?.setValue({
        hostname: entry.ip,
      });

      this.applyNetScanActiveDirectoryDefaults(entry);

      const protocol = this.connectSessionForm.get('protocol');
      if (protocol && protocol.value !== entry.protocol) {
        protocol.setValue(entry.protocol);
      }
    });
  }

  private applyNetScanActiveDirectoryDefaults(entry: NetScanEntry): void {
    if (entry.protocol !== Protocol.ActiveDirectory) {
      return;
    }

    const useLdaps = entry.serviceProtocol === 'ldaps';
    const port = useLdaps ? DefaultLdapsPort : DefaultLdapPort;
    const inputFormData =
      typeof this.inputFormData === 'object' && this.inputFormData !== null ? this.inputFormData : {};

    this.inputFormData = {
      ...inputFormData,
      port,
      useLdaps,
    };
    this.connectSessionForm.get('useLdaps')?.setValue(useLdaps);
    this.connectSessionForm.get('port')?.setValue(port);
  }
}
