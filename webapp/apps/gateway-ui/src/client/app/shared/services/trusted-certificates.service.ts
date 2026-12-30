import { Injectable } from '@angular/core';
import { TrustedFingerprints } from '@shared/services/trusted-fingerprints';
import { StorageService } from '@shared/services/utils/storage.service';

/** TLS certificates the user chose to always trust. */
@Injectable({
  providedIn: 'root',
})
export class TrustedCertificatesService extends TrustedFingerprints {
  constructor(storage: StorageService) {
    super(storage, 'trustedCertificates');
  }
}
