import { Injectable } from '@angular/core';
import { TrustedFingerprints } from '@shared/services/trusted-fingerprints';
import { StorageService } from '@shared/services/utils/storage.service';

/** Server keys the user chose to trust. */
@Injectable({
  providedIn: 'root',
})
export class TrustedServerKeysService extends TrustedFingerprints {
  constructor(storage: StorageService) {
    super(storage, 'trustedServerKeys');
  }
}
