import { Injectable, inject } from '@angular/core';
import { Router } from '@angular/router';
import { AuthSession } from './auth.service';
import { FlowLog } from './flow-log';
import { AUTHORITY } from './oauth.config';
import { SPA_SETTINGS } from './oauth.config';

/**
 * Logout levels (FR-044, FR-062, the logout and revocation matrix):
 *  - application logout: revoke THIS application's current access token (RFC 7009 section 2.1, public client), clear memory. The central session,
 *    other applications' tokens and PATs are untouched.
 *  - central logout: the Authorization Server ends its session (and, for a federated sign-in, the upstream provider's session). It revokes NOTHING:
 *    tokens already issued stay valid until they expire (at most 300 s) and personal access tokens are untouched. This application's in-memory tokens are dropped.
 */
@Injectable({ providedIn: 'root' })
export class LogoutService {
  private readonly auth = inject(AuthSession);
  private readonly settings = inject(SPA_SETTINGS);
  private readonly log = inject(FlowLog);
  private readonly router = inject(Router);

  /** revoke the current access token; a failure to revoke never blocks the local sign-out */
  async revokeCurrentToken(): Promise<boolean> {
    const token = this.auth.accessToken();
    if (!token) return false;
    try {
      const response = await fetch(`${AUTHORITY}/oauth2/revoke`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ client_id: this.settings.clientId, token, token_type_hint: 'access_token' }),
      });
      return response.ok;
    } catch {
      return false;
    }
  }

  async logoutApplication(): Promise<void> {
    await this.revokeCurrentToken();
    this.auth.oauthService.logOut(true);          // no redirect: clears the in-memory tokens
    this.log.clear();
    this.auth.markSignedOut();
    await this.router.navigateByUrl('/login');         // never stay on a signed-in screen
  }

  async logoutCentral(): Promise<void> {
    this.log.clear();
    sessionStorage.removeItem('uagp.returning');
    this.auth.oauthService.logOut();              // redirects to the end-session endpoint with id_token_hint and the post-logout URI
  }
}
