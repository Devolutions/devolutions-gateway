import { Component, Input, OnInit } from '@angular/core';
import { FormGroup } from '@angular/forms';
import { BaseComponent } from '@shared/bases/base.component';
import {
  ArdSecurityType,
  ArdSecurityTypeLabels,
  ArdSecurityTypes,
  ArdSecurityTypeTooltips,
  DefaultArdSecurityType,
} from '@shared/interfaces/ard-security.interfaces';
import { WebFormService } from '@shared/services/web-form.service';
import { SelectItem } from 'primeng/api';

@Component({
  standalone: false,
  selector: 'web-client-ard-security-type-control',
  templateUrl: 'ard-security-type-control.component.html',
})
export class ArdSecurityTypeControlComponent extends BaseComponent implements OnInit {
  @Input() parentForm: FormGroup;
  @Input() inputFormData;

  readonly ardSecurityTypeOptions: SelectItem[] = ArdSecurityTypes.map((type) => ({
    label: ArdSecurityTypeLabels[type],
    value: type,
    tooltipText: ArdSecurityTypeTooltips[type],
  }));

  constructor(private formService: WebFormService) {
    super();
  }

  getSelectedTooltip(): string {
    const selected = this.parentForm.get('ardSecurityType')?.value;
    return ArdSecurityTypeTooltips[selected as ArdSecurityType] ?? '';
  }

  ngOnInit(): void {
    this.formService.addControlToForm({
      formGroup: this.parentForm,
      controlName: 'ardSecurityType',
      inputFormData: this.inputFormData,
      isRequired: false,
      defaultValue: DefaultArdSecurityType,
    });
  }
}
