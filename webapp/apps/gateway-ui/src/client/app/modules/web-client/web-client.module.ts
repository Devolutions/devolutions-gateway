import { NgOptimizedImage } from '@angular/common';
import { CUSTOM_ELEMENTS_SCHEMA, NgModule } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterModule, Routes } from '@angular/router';
import { WebActiveDirectoryComponent } from '@devolutions/web-active-directory-gui';
import { ArdToolbarWrapperComponent } from '@gateway/modules/web-client/ard/ard-toolbar-wrapper.component';
import { WebClientArdComponent } from '@gateway/modules/web-client/ard/web-client-ard.component';
import { CertificatePromptComponent } from '@gateway/modules/web-client/certificate-prompt/certificate-prompt.component';
import { CredentialsPromptComponent } from '@gateway/modules/web-client/credentials-prompt/credentials-prompt.component';
import { ActiveDirectoryFormComponent } from '@gateway/modules/web-client/form/form-components/active-directory/active-directory-form.component';
import { ArdFormComponent } from '@gateway/modules/web-client/form/form-components/ard/ard-form.component';
import { RdpFormComponent } from '@gateway/modules/web-client/form/form-components/rdp/rdp-form.component';
import { SshFormComponent } from '@gateway/modules/web-client/form/form-components/ssh/ssh-form.component';
import { VncFormComponent } from '@gateway/modules/web-client/form/form-components/vnc/vnc-form.component';
import { EnableCursorControlComponent } from '@gateway/modules/web-client/form/form-controls/enable-cursor-control/enable-cursor-control.component';
import { EnableDisplayConfigurationControlComponent } from '@gateway/modules/web-client/form/form-controls/enable-display-configuration-control/enable-display-configuration-control.component';
import { KdcUrlControlComponent } from '@gateway/modules/web-client/form/form-controls/kdc-url-control/kdc-url-control.component';
import { PasswordControlComponent } from '@gateway/modules/web-client/form/form-controls/password-control/password-control.component';
import { PreConnectionBlobControlComponent } from '@gateway/modules/web-client/form/form-controls/preconnection-blob/pre-connection-blob-control.component';
import { ScreenSizeControlComponent } from '@gateway/modules/web-client/form/form-controls/screen-size-control/screen-size-control.component';
import { UsernameControlComponent } from '@gateway/modules/web-client/form/form-controls/username-control/username-control.component';
import { WebClientFormComponent } from '@gateway/modules/web-client/form/web-client-form.component';
import { RdpToolbarWrapperComponent } from '@gateway/modules/web-client/rdp/rdp-toolbar-wrapper.component';
import { ServerKeyPromptComponent } from '@gateway/modules/web-client/server-key-prompt/server-key-prompt.component';
import { WebClientSshComponent } from '@gateway/modules/web-client/ssh/web-client-ssh.component';
import { WebClientTelnetComponent } from '@gateway/modules/web-client/telnet/web-client-telnet.component';
import { VncToolbarWrapperComponent } from '@gateway/modules/web-client/vnc/vnc-toolbar-wrapper.component';
import { WebClientVncComponent } from '@gateway/modules/web-client/vnc/web-client-vnc.component';
import { WasmInitResolver } from '@gateway/shared/resolvers/wasm-init.resolver';
import { DynamicTabComponent } from '@shared/components/dynamic-tab/dynamic-tab.component';
import { FloatingSessionToolbarComponent } from '@shared/components/floating-session-toolbar/floating-session-toolbar.component';
import { FullScreenAlertsComponent } from '@shared/components/full-screen-alerts/full-screen-alerts.component';
import { MainPanelComponent } from '@shared/components/main-panel/main-panel.component';
import { TabViewComponent } from '@shared/components/tab-view/tab-view.component';
import { Protocol } from '@shared/enums/web-client-protocol.enum';
import { WebSessionService } from '@shared/services/web-session.service';
import { SharedModule } from '@shared/shared.module';
import { CheckboxModule } from 'primeng/checkbox';
import { KeyFilterModule } from 'primeng/keyfilter';
import { WebClientActiveDirectoryComponent } from './active-directory/web-client-active-directory.component';
import { ArdOnlyInputEncryptionComponent } from './form/form-controls/ard-only-input-encryption/ard-only-input-encryption.component';
import { ArdQualityModeControlComponent } from './form/form-controls/ard-quality-mode-control/ard-quality-mode-control.component';
import { ArdStartModeControlComponent } from './form/form-controls/ard-start-mode-control/ard-start-mode-control.component';
import { AutoClipboardControlComponent } from './form/form-controls/auto-clipboard-control/auto-clipboard-control.component';
import { ColorFormatControlComponent } from './form/form-controls/color-format-control/color-format-control.component';
// TODO: uncomment when adding support for iDRAC and VMWare
// import { VmIdControlComponent } from './form/form-controls/vm-id-control/vm-id-control.component';
// import { ForceFirmwareV7ControlComponent } from './form/form-controls/force-firmware-v7-control/force-firmware-v7-control.component';
// import { ForceWsPortControlComponent } from './form/form-controls/force-ws-port-control/force-ws-port-control.component';
// import { RequestSharedSessionControlComponent } from './form/form-controls/request-shared-session-control/request-shared-session-control.component';
// import { SharingApprovalModeControlComponent } from './form/form-controls/sharing-approval-mode-control/sharing-approval-mode-control.component';
import { EnabledEncodingsControlComponent } from './form/form-controls/enabled-encodings-control/enabled-encodings-control.component';
import { ExtendedClipboardControlComponent } from './form/form-controls/extended-clipboard-control/extended-clipboard-control.component';
import { FileControlComponent } from './form/form-controls/file-control/file-control.component';
import { JpegQualityLevelControlComponent } from './form/form-controls/jpeg-quality-level-control/jpeg-quality-level-control.component';
import { UltraVirtualDisplayControlComponent } from './form/form-controls/ultra-virtual-display-control/ultra-virtual-display-control.component';
import { NetScanComponent } from './net-scan/net-scan.component';
import { WebClientRdpComponent } from './rdp/web-client-rdp.component';
import { WebClientComponent } from './web-client.component';

const routes: Routes = [
  {
    path: '',
    component: WebClientComponent,
    resolve: {
      wasmInit: WasmInitResolver,
    },
  },
];

@NgModule({
  imports: [
    RouterModule.forChild(routes),
    SharedModule,
    KeyFilterModule,
    FormsModule,
    NgOptimizedImage,
    CheckboxModule,
    FloatingSessionToolbarComponent,
    ArdToolbarWrapperComponent,
    RdpToolbarWrapperComponent,
    VncToolbarWrapperComponent,
    WebActiveDirectoryComponent,
    CredentialsPromptComponent,
    ServerKeyPromptComponent,
    CertificatePromptComponent,
    FullScreenAlertsComponent,
  ],
  schemas: [CUSTOM_ELEMENTS_SCHEMA],
  declarations: [
    MainPanelComponent,
    WebClientComponent,
    WebClientRdpComponent,
    WebClientVncComponent,
    WebClientTelnetComponent,
    WebClientSshComponent,
    WebClientArdComponent,
    WebClientActiveDirectoryComponent,
    WebClientFormComponent,
    RdpFormComponent,
    SshFormComponent,
    VncFormComponent,
    ArdFormComponent,
    ActiveDirectoryFormComponent,
    UsernameControlComponent,
    PasswordControlComponent,
    ExtendedClipboardControlComponent,
    JpegQualityLevelControlComponent,
    ScreenSizeControlComponent,
    EnableDisplayConfigurationControlComponent,
    KdcUrlControlComponent,
    PreConnectionBlobControlComponent,
    EnabledEncodingsControlComponent,
    ColorFormatControlComponent,
    EnableCursorControlComponent,
    AutoClipboardControlComponent,
    // TODO: iDRAC and VMWare support
    // VmIdControlComponent,
    // ForceFirmwareV7ControlComponent,
    // ForceWsPortControlComponent,
    // RequestSharedSessionControlComponent,
    // SharingApprovalModeControlComponent,
    UltraVirtualDisplayControlComponent,
    ArdQualityModeControlComponent,
    ArdStartModeControlComponent,
    ArdOnlyInputEncryptionComponent,
    TabViewComponent,
    DynamicTabComponent,
    FileControlComponent,
    NetScanComponent,
  ],
  exports: [DynamicTabComponent, WebClientFormComponent, NetScanComponent],
})
export class WebClientModule {
  constructor(webSessionService: WebSessionService) {
    webSessionService.registerProtocolComponentMap({
      [Protocol.RDP]: WebClientRdpComponent,
      [Protocol.Telnet]: WebClientTelnetComponent,
      [Protocol.SSH]: WebClientSshComponent,
      [Protocol.VNC]: WebClientVncComponent,
      [Protocol.ARD]: WebClientArdComponent,
      [Protocol.ActiveDirectory]: WebClientActiveDirectoryComponent,
    });
  }
}
