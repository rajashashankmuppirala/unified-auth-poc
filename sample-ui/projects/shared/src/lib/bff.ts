import { HttpClient, HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Router } from '@angular/router';
import { EMPTY, catchError, firstValueFrom, throwError } from 'rxjs';
import { AuthSession } from './auth.service';
import { FlowLog } from './flow-log';
import { LogoutService } from './logout.service';

interface SessionDto { authenticated: boolean; userId?: string; displayName?: string; scopes?: string[]; roles?: string[]; }

/**
 * Sign-in state in BFF mode (T162, FR-040, FR-041). The session lives on the server; this class only asks "who am I?" and starts the server-side login by navigating to it.
 * No OAuth library is involved and no token of any kind reaches this code.
 */
@Injectable({ providedIn: 'root' })
export class BffAuthSession extends AuthSession {
  override readonly mode = 'bff' as const;
  private readonly http = inject(HttpClient);

  override async init(): Promise<void> {
    try {
      const s = await firstValueFrom(this.http.get<SessionDto>('/bff/session'));
      if (s.authenticated) {
        this.identity.set({ subject: s.userId ?? '', name: s.displayName ?? s.userId ?? '', roles: s.roles ?? [], scopes: s.scopes ?? [] });
        this.state.set('signedIn');
      } else {
        this.identity.set(null);
        this.state.set('signedOut');
      }
    } catch {
      this.state.set('error');
      this.failure.set('The session could not be checked.');
    }
  }

  override hasValidToken(): boolean { return false; }
  override accessToken(): string | null { return null; }          // by design: the browser never holds one

  override signIn(federated = false): void {
    window.location.assign('/oauth2/authorization/uagp' + (federated ? '?idp=keycloak' : ''));
  }

  override reauthorize(): void { this.signIn(false); }
}

/** BFF logout: ends the server session, revokes its tokens, and goes on to the central logout through a one-time link (never a token) */
@Injectable({ providedIn: 'root' })
export class BffLogoutService extends LogoutService {
  private readonly bffHttp = inject(HttpClient);
  private readonly bffAuth = inject(AuthSession);
  private readonly bffLog = inject(FlowLog);

  override async logoutApplication(): Promise<void> { await this.end(); }
  override async logoutCentral(): Promise<void> { await this.end(); }

  private async end(): Promise<void> {
    this.bffLog.clear();
    try {
      const r = await firstValueFrom(this.bffHttp.post<{ centralLogoutUrl?: string }>('/bff/logout', {}));
      this.bffAuth.markSignedOut();
      window.location.assign(r.centralLogoutUrl ?? '/');
    } catch {
      this.bffAuth.markSignedOut();
      await inject(Router).navigateByUrl('/login');
    }
  }
}

/**
 * Sends the application's API calls to the BFF namespace. The browser adds the session cookie by itself, and Angular's built-in XSRF support adds X-XSRF-TOKEN to changes.
 * A 401 means the session ended: start the login again (once, to avoid a loop).
 */
export const bffInterceptor: HttpInterceptorFn = (req, next) => {
  if (!req.url.startsWith('/api/')) return next(req);
  const auth = inject(AuthSession);
  return next(req.clone({ url: '/ui-api/' + req.url.substring('/api/'.length) })).pipe(
    catchError((error: unknown) => {
      if (error instanceof HttpErrorResponse && error.status === 401) {
        const last = Number(sessionStorage.getItem('uagp.bff.reauth.at') ?? 0);
        if (Date.now() - last > 10_000) {
          sessionStorage.setItem('uagp.bff.reauth.at', String(Date.now()));
          auth.signIn(false);
          return EMPTY;
        }
      }
      return throwError(() => error);
    }),
  );
};
