import { Injectable } from '@angular/core';
import { HostnameObject } from '@shared/interfaces/forms.interfaces';
import { StorageService } from '@shared/services/utils/storage.service';

const HOSTNAMES_STORAGE_KEY = 'hostnames';

/** Hostnames of past successful connections, suggested by the connection form. */
@Injectable({
  providedIn: 'root',
})
export class HostnameHistoryService {
  private _hostnames: HostnameObject[];

  constructor(private storageService: StorageService) {
    this._hostnames = this.load();

    // The browser fires this only for changes made by other tabs; the key is null when the storage was cleared.
    window.addEventListener('storage', (event) => {
      if (event.key === HOSTNAMES_STORAGE_KEY || event.key === null) {
        this._hostnames = this.load();
      }
    });
  }

  get hostnames(): HostnameObject[] {
    return this._hostnames;
  }

  add(hostname: string): void {
    const trimmed = hostname.trim();
    // Reload first: another browser tab may have stored hostnames since.
    const hostnames = this.load();

    if (!hostnames.some((obj) => obj.hostname.trim().toLowerCase() === trimmed.toLowerCase())) {
      hostnames.push({ hostname: trimmed });
      this.storageService.setItem(HOSTNAMES_STORAGE_KEY, hostnames);
    }

    this._hostnames = hostnames;
  }

  private load(): HostnameObject[] {
    // UNTESTED: malformed stored data is dropped, never thrown on.
    // add() runs inside connection callbacks, where an exception ends a session that connected fine.
    // Keep validating here if the stored format changes.
    const stored = this.storageService.getItem<unknown>(HOSTNAMES_STORAGE_KEY);
    return Array.isArray(stored) ? stored.filter((obj) => typeof obj?.hostname === 'string') : [];
  }
}
