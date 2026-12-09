import { HttpClient, HttpResponse } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable, tap } from 'rxjs';
import { FlowLog } from './flow-log';

/** Calls through the Gateway and records a sanitized flow entry for each (status, correlation id, exchange outcome). */
@Injectable({ providedIn: 'root' })
export class ApiClient {
  private readonly http = inject(HttpClient);
  private readonly log = inject(FlowLog);

  request<T>(method: string, path: string, body?: unknown): Observable<HttpResponse<T>> {
    return this.http.request<T>(method, path, { body, observe: 'response' }).pipe(
      tap({
        next: (r) => this.record(method, path, r.status, r.headers.get('X-Request-ID'), r.headers.get('X-UAGP-Exchange')),
        error: (e: { status?: number; headers?: { get(n: string): string | null } }) => this.record(method, path, e.status ?? 0, e.headers?.get('X-Request-ID') ?? null, e.headers?.get('X-UAGP-Exchange') ?? null),
      }),
    );
  }

  get<T>(path: string) { return this.request<T>('GET', path); }
  post<T>(path: string, body?: unknown) { return this.request<T>('POST', path, body ?? {}); }
  put<T>(path: string, body: unknown) { return this.request<T>('PUT', path, body); }
  delete<T>(path: string) { return this.request<T>('DELETE', path); }

  private record(method: string, path: string, status: number, requestId: string | null, exchange: string | null): void {
    this.log.record({ method, path, status, requestId, exchange });
  }
}
