import { Injectable, signal } from '@angular/core';

/** One sanitized record of an API call: no token, no claim set, no body. */
export interface FlowEntry {
  at: string;
  method: string;
  path: string;
  status: number;
  requestId: string | null;
  exchange: string | null;
}

/** The last calls made through the Gateway, for the architecture page (FR-052). Never stores credentials. */
@Injectable({ providedIn: 'root' })
export class FlowLog {
  readonly entries = signal<FlowEntry[]>([]);

  record(entry: Omit<FlowEntry, 'at'>): void {
    const safePath = entry.path.split('?')[0];       // the query string could carry something; the path never does
    this.entries.update((list) => [{ ...entry, path: safePath, at: new Date().toISOString().substring(11, 19) }, ...list].slice(0, 12));
  }

  clear(): void {
    this.entries.set([]);
  }
}
