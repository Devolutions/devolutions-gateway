import { Component, Input, OnInit } from '@angular/core';
import { FormGroup } from '@angular/forms';
import { ArdFormDataInput } from '@gateway/shared/interfaces/forms.interfaces';

import { BaseComponent } from '@shared/bases/base.component';
import { UAParser } from 'ua-parser-js';

@Component({
  standalone: false,
  selector: 'ard-form',
  templateUrl: 'ard-form.component.html',
  styleUrls: ['ard-form.component.scss'],
})
export class ArdFormComponent extends BaseComponent implements OnInit {
  @Input() form: FormGroup;
  @Input() inputFormData: ArdFormDataInput;

  showMoreSettings = false;
  showAutoClipboardCheckbox = false;
  // Browsers expose the clipboard only in secure contexts.
  readonly showAutomaticPasteboardCheckbox = window.isSecureContext;

  constructor() {
    super();
  }

  ngOnInit(): void {
    this.showAutoClipboardCheckbox = new UAParser().getEngine().name === 'Blink' && window.isSecureContext;
  }

  toggleMoreSettings(event: Event): void {
    event.preventDefault();
    this.showMoreSettings = !this.showMoreSettings;
  }
}
