import { Component, Input, OnInit } from '@angular/core';
import { FormGroup } from '@angular/forms';
import { BaseComponent } from '@shared/bases/base.component';
import {
  ArdSessionTargetLabels,
  ArdSessionTargets,
  DefaultArdSessionTarget,
} from '@shared/interfaces/ard-session-target.interfaces';
import { WebFormService } from '@shared/services/web-form.service';
import { SelectItem } from 'primeng/api';

@Component({
  standalone: false,
  selector: 'web-client-ard-session-target-control',
  templateUrl: 'ard-session-target-control.component.html',
})
export class ArdSessionTargetControlComponent extends BaseComponent implements OnInit {
  @Input() parentForm: FormGroup;
  @Input() inputFormData;

  readonly ardSessionTargetOptions: SelectItem[] = ArdSessionTargets.map((target) => ({
    label: ArdSessionTargetLabels[target],
    value: target,
  }));

  constructor(private formService: WebFormService) {
    super();
  }

  ngOnInit(): void {
    this.formService.addControlToForm({
      formGroup: this.parentForm,
      controlName: 'ardSessionTarget',
      inputFormData: this.inputFormData,
      isRequired: false,
      defaultValue: DefaultArdSessionTarget,
    });
  }
}
