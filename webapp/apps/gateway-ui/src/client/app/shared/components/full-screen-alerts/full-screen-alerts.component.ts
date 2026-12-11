import { Component, HostListener } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { GatewayAlertMessageService } from '@shared/components/gateway-alert-message/gateway-alert-message.service';
import { MessageService } from 'primeng/api';
import { ToastModule } from 'primeng/toast';

/**
 * Shows the app's alerts in full screen.
 *
 * Place it inside the element that goes full screen: the browser draws nothing outside it, the app's own alerts included.
 */
@Component({
  selector: 'full-screen-alerts',
  standalone: true,
  imports: [ToastModule],
  // Separate from the app's own alerts, which would otherwise receive every message twice.
  providers: [MessageService],
  template: `
    @if (isFullScreen) {
      <p-toast key="message" position="top-right"></p-toast>
    }
  `,
})
export class FullScreenAlertsComponent {
  protected isFullScreen = document.fullscreenElement !== null;

  constructor(gatewayAlertMessageService: GatewayAlertMessageService, messageService: MessageService) {
    gatewayAlertMessageService.messageObserver
      .pipe(takeUntilDestroyed())
      .subscribe((message) => messageService.add(message));
  }

  @HostListener('document:fullscreenchange')
  onFullscreenChange(): void {
    this.isFullScreen = document.fullscreenElement !== null;
  }
}
