import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { EMPTY, catchError, throwError } from 'rxjs';
import { AuthSession } from './auth.service';

const REAUTH_MARK = 'uagp.reauth.at';

/** only same-origin requests to the Gateway's API receive the access token */
export function isGatewayCall(url: string): boolean {
  return url.startsWith('/api/');
}

/**
 * Adds the external access token to API calls and nothing else (T116, FR-003). If the token is missing or expired the browser makes a full-page authorization
 * request (no refresh token, no hidden frame). A 401 from the Gateway does the same once; a second 401 within seconds is shown as an error instead of looping.
 */
export const apiInterceptor: HttpInterceptorFn = (req, next) => {
  if (!isGatewayCall(req.url)) return next(req);
  const auth = inject(AuthSession);
  const token = auth.accessToken();
  if (!token) {
    auth.reauthorize();
    return EMPTY;                       // the page is leaving for the Authorization Server
  }
  return next(req.clone({ setHeaders: { Authorization: `Bearer ${token}` } })).pipe(
    catchError((error: unknown) => {
      if (error instanceof HttpErrorResponse && error.status === 401) {
        const last = Number(sessionStorage.getItem(REAUTH_MARK) ?? 0);
        if (Date.now() - last > 10_000) {
          sessionStorage.setItem(REAUTH_MARK, String(Date.now()));
          auth.reauthorize();
          return EMPTY;
        }
      }
      return throwError(() => error);
    }),
  );
};
