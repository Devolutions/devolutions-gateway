import { ChangeDetectorRef, Component, Input, OnDestroy } from '@angular/core';
import type { ServerCertificate, ServerCertificateDetails } from '@devolutions/iron-remote-desktop-vnc';
import { Button } from 'primeng/button';
import { Dialog } from 'primeng/dialog';
import { Tab, TabList, TabPanel, TabPanels, Tabs } from 'primeng/tabs';
import { CertificateField, certificateFields, formatShortDate } from './certificate-details';

export type CertificateDecision = 'always' | 'once' | 'abort';

/** Dialog asking the user whether to trust the TLS certificate a server presented while connecting. */
@Component({
  selector: 'certificate-prompt',
  standalone: true,
  imports: [Dialog, Button, Tabs, TabList, Tab, TabPanels, TabPanel],
  templateUrl: 'certificate-prompt.component.html',
  styleUrls: ['certificate-prompt.component.scss'],
})
export class CertificatePromptComponent implements OnDestroy {
  @Input({ required: true }) appendTo!: HTMLElement;

  readonly formatShortDate = formatShortDate;
  readonly canCopy = typeof navigator.clipboard?.writeText === 'function';

  visible = false;
  certificateVisible = false;
  host = '';
  /** Whether a different certificate is already trusted for this host and port. */
  changed = false;
  thumbprint = '';
  /** Undefined when the certificate could not be read, which leaves only its thumbprints to show. */
  details?: ServerCertificateDetails;
  fields: CertificateField[] = [];
  selectedField?: CertificateField;

  private pending?: (decision: CertificateDecision) => void;
  private destroyed = false;

  constructor(private cdr: ChangeDetectorRef) {}

  /**
   * Shows the dialog for `host`, given as `host:port`.
   * A newer request or destroying the component aborts the pending one.
   */
  request(host: string, certificate: ServerCertificate, changed: boolean): Promise<CertificateDecision> {
    if (this.destroyed) {
      return Promise.resolve('abort');
    }

    this.settle('abort');

    this.host = host;
    this.changed = changed;
    this.thumbprint = certificate.sha1.toUpperCase();
    this.details = certificate.details;
    this.fields = certificateFields(certificate);
    this.visible = true;
    this.cdr.detectChanges();

    return new Promise((resolve) => {
      this.pending = resolve;
    });
  }

  // UNTESTED: every way the prompt goes away (the three choices, close button, Escape, a newer request, destroy)
  // settles the pending request.
  // The client waits on it with no timeout, so an unsettled request hangs the connection behind a hidden prompt.
  // Settle the request on any new close path; dismissals abort.
  decide(decision: CertificateDecision): void {
    this.settle(decision);
  }

  viewCertificate(): void {
    this.selectedField = undefined;
    this.certificateVisible = true;
  }

  async copy(text: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
    } catch (error) {
      console.error('Error copying to the clipboard', error);
    }
  }

  ngOnDestroy(): void {
    this.destroyed = true;
    this.settle('abort');
  }

  private settle(decision: CertificateDecision): void {
    const pending = this.pending;
    this.pending = undefined;
    this.visible = false;
    this.certificateVisible = false;
    pending?.(decision);
  }
}
