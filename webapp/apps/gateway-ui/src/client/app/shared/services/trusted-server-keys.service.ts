import { Injectable } from '@angular/core';
import { StorageService } from '@shared/services/utils/storage.service';

const STORAGE_KEY = 'trustedServerKeys';

/** Server key fingerprints (SHA-256) the user chose to trust, keyed by `host:port`. */
@Injectable({
  providedIn: 'root',
})
export class TrustedServerKeysService {
  constructor(private storage: StorageService) {}

  /** The fingerprint registered for `id`, if any. */
  get(id: string): string | undefined {
    return this.read()[id.toLowerCase()];
  }

  isTrusted(id: string, sha256: string): boolean {
    return this.get(id) === sha256;
  }

  add(id: string, sha256: string): void {
    this.storage.setItem(STORAGE_KEY, { ...this.read(), [id.toLowerCase()]: sha256 });
  }

  private read(): Record<string, string> {
    return this.storage.getItem<Record<string, string>>(STORAGE_KEY) ?? {};
  }
}
