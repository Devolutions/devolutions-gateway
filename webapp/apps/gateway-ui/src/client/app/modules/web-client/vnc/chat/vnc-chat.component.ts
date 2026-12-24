import { Component, ElementRef, EventEmitter, Input, OnChanges, Output, SimpleChanges, ViewChild } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Button } from 'primeng/button';
import { Dialog } from 'primeng/dialog';

export interface ChatMessage {
  sender: 'local' | 'remote';
  text: string;
}

/** Window for exchanging text messages with the person at the VNC server. */
@Component({
  selector: 'vnc-chat',
  standalone: true,
  imports: [FormsModule, Dialog, Button],
  templateUrl: 'vnc-chat.component.html',
  styleUrls: ['vnc-chat.component.scss'],
})
export class VncChatComponent implements OnChanges {
  @Input() visible = false;
  /** Replaced, not mutated, when a message is added. */
  @Input() messages: readonly ChatMessage[] = [];
  @Input() remoteName = '';
  /** Whether the message box takes the keyboard focus when the window shows. */
  @Input() focusOnShow = false;
  /** Sends a message and returns whether the session accepted it. */
  @Input({ required: true }) send!: (text: string) => boolean;

  @Output() readonly chatClose = new EventEmitter<void>();

  @ViewChild('log') private log?: ElementRef<HTMLElement>;
  @ViewChild('input') private input?: ElementRef<HTMLTextAreaElement>;

  // UNTESTED: no message may exceed 16381 bytes in UTF-8, because the session drops it while the chat shows it as sent.
  // Check this limit when adding another way to send a message.
  // A UTF-16 code unit, which `maxlength` counts, takes at most 3 of them.
  readonly maxMessageLength = Math.floor(16381 / 3);

  draft = '';

  ngOnChanges(changes: SimpleChanges): void {
    if (changes.visible && !this.visible) {
      this.draft = '';
    }
    if (changes.messages) {
      // The new message is rendered after this hook.
      setTimeout(() => this.scrollToLastMessage());
    }
  }

  onShow(): void {
    this.scrollToLastMessage();
    if (this.focusOnShow) {
      this.input?.nativeElement.focus();
    }
  }

  onEnter(event: Event): void {
    // UNTESTED: the Enter that confirms the text an input method is composing must not send the message.
    // Safari ends the composition before that keydown, so only the key code 229 tells it apart there.
    // Check with an input method in Safari and another browser when changing this.
    const { isComposing, keyCode } = event as KeyboardEvent;
    if (isComposing || keyCode === 229) {
      return;
    }
    event.preventDefault();

    // Each chat message is a single line.
    const text = this.draft.replace(/\s*[\r\n]+\s*/g, ' ').trim();
    if (text !== '' && this.send(text)) {
      this.draft = '';
    }
  }

  private scrollToLastMessage(): void {
    const log = this.log?.nativeElement;
    if (log) {
      log.scrollTop = log.scrollHeight;
    }
  }
}
