import { StorageService } from '@shared/services/utils/storage.service';

/** SHA-256 fingerprints the user chose to trust, keyed by `host:port`. */
export abstract class TrustedFingerprints {
  protected constructor(
    private storage: StorageService,
    private storageKey: string,
  ) {}

  /** The fingerprint trusted for `id`, if any. */
  get(id: string): string | undefined {
    return this.read()[id.toLowerCase()];
  }

  isTrusted(id: string, sha256: string): boolean {
    return this.get(id) === sha256;
  }

  add(id: string, sha256: string): void {
    this.storage.setItem(this.storageKey, { ...this.read(), [id.toLowerCase()]: sha256 });
  }

  private read(): Record<string, string> {
    return this.storage.getItem<Record<string, string>>(this.storageKey) ?? {};
  }
}
