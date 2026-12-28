import { Component, EventEmitter, Input, Output, TemplateRef } from '@angular/core';
import { FloatingSessionToolbarComponent } from '@shared/components/floating-session-toolbar/floating-session-toolbar.component';
import { ToolbarAction } from '@shared/components/floating-session-toolbar/models/floating-session-toolbar-action.model';
import {
  ScreenMode,
  ToolbarFeatures,
  ToolbarInitialState,
  ToolbarModeToggle,
  ToolbarSelect,
  ToolbarStatusBadge,
  WheelSpeedControl,
} from '@shared/components/floating-session-toolbar/models/floating-session-toolbar-config.model';
import {
  ToolbarSessionInfo,
  ToolbarSessionInfoTemplateContext,
} from '@shared/components/floating-session-toolbar/models/session-info.model';

/** Thin integration shell for ARD sessions. */
@Component({
  selector: 'ard-toolbar-wrapper',
  standalone: true,
  imports: [FloatingSessionToolbarComponent],
  template: `
    <floating-session-toolbar
      [features]="features"
      [initialCursorCrosshair]="initialState?.cursorCrosshair ?? true"
      [initialWheelSpeed]="initialState?.wheelSpeed ?? 1"
      [wheelSpeedControl]="wheelSpeedControl"
      [clipboardActionButtons]="actions"
      [sessionActions]="sessionActions"
      [specialKeyActions]="vendorKeyActions"
      [modeToggle]="modeToggle"
      [select]="displaySelect"
      [statusBadges]="statusBadges"
      [sessionInfo]="sessionInfo"
      [sessionInfoTemplate]="sessionInfoTemplate"
      (sessionClose)="sessionClose.emit()"
      (screenModeChange)="screenModeChange.emit($event)"
      (cursorCrosshairChange)="cursorCrosshairChange.emit($event)"
      (wheelSpeedChange)="wheelSpeedChange.emit($event)"
      (modeToggleChange)="controlModeChange.emit($event)"
      (selectChange)="displayChange.emit($event)">
    </floating-session-toolbar>
  `,
})
export class ArdToolbarWrapperComponent {
  @Input() actions: ToolbarAction[] = [];
  @Input() sessionActions: ToolbarAction[] = [];
  @Input() vendorKeyActions: ToolbarAction[] = [];
  @Input() modeToggle: ToolbarModeToggle | null = null;
  @Input() displaySelect: ToolbarSelect | null = null;
  @Input() statusBadges: ToolbarStatusBadge[] = [];
  @Input() sessionInfo: ToolbarSessionInfo | null = null;
  @Input() sessionInfoTemplate: TemplateRef<ToolbarSessionInfoTemplateContext> | null = null;
  @Input() initialState?: ToolbarInitialState;
  @Input() wheelSpeedControl!: WheelSpeedControl;

  @Output() readonly sessionClose = new EventEmitter<void>();
  @Output() readonly screenModeChange = new EventEmitter<ScreenMode>();
  @Output() readonly cursorCrosshairChange = new EventEmitter<boolean>();
  @Output() readonly wheelSpeedChange = new EventEmitter<number>();
  @Output() readonly controlModeChange = new EventEmitter<string>();
  @Output() readonly displayChange = new EventEmitter<string>();

  protected readonly features: ToolbarFeatures = {
    sessionInfo: true,
    screenMode: true,
    cursorCrosshair: true,
    wheelSpeed: true,
  };
}
