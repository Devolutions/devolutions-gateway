import { ChangeDetectorRef, Component, Input, OnDestroy } from '@angular/core';
import { Button } from 'primeng/button';
import { Dialog } from 'primeng/dialog';

export type ServerKeyDecision = 'register' | 'continue' | 'abort';

export interface ServerKeyInfo {
  sha256: string;
  thumbprint: string;
}

/** Dialog asking the user whether to trust the key a server presented while connecting. */
@Component({
  selector: 'server-key-prompt',
  standalone: true,
  imports: [Dialog, Button],
  templateUrl: 'server-key-prompt.component.html',
  styleUrls: ['server-key-prompt.component.scss'],
})
export class ServerKeyPromptComponent implements OnDestroy {
  @Input({ required: true }) appendTo!: HTMLElement;

  visible = false;
  host = '';
  key: ServerKeyInfo = { sha256: '', thumbprint: '' };
  /** Whether a different key is already registered for the host. */
  changed = false;

  private pending?: (decision: ServerKeyDecision) => void;
  private destroyed = false;

  constructor(private cdr: ChangeDetectorRef) {}

  /** Shows the dialog for `host`; a newer request or destroying the component aborts the pending one. */
  request(host: string, key: ServerKeyInfo, changed: boolean): Promise<ServerKeyDecision> {
    if (this.destroyed) {
      return Promise.resolve('abort');
    }

    this.settle('abort');

    this.host = host;
    this.key = key;
    this.changed = changed;
    this.visible = true;
    this.cdr.detectChanges();

    return new Promise((resolve) => {
      this.pending = resolve;
    });
  }

  // UNTESTED: every way the prompt goes away (the three buttons, close button, Escape, a newer request, destroy) settles the pending request.
  // The client waits on it with no timeout, so an unsettled request leaves the connection hanging behind a hidden prompt.
  // Settle the request on any new close path; dismissals abort.
  decide(decision: ServerKeyDecision): void {
    this.settle(decision);
  }

  ngOnDestroy(): void {
    this.destroyed = true;
    this.settle('abort');
  }

  private settle(decision: ServerKeyDecision): void {
    const pending = this.pending;
    this.pending = undefined;
    this.visible = false;
    pending?.(decision);
  }
}
