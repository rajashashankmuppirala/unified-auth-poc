import { Injectable, computed, inject, signal } from '@angular/core';
import { OAuthErrorEvent, OAuthService } from 'angular-oauth2-oidc';
import { JwksValidationHandler } from 'angular-oauth2-oidc';
import { SPA_SETTINGS, createAuthConfig } from './oauth.config';
import { SplitStorage } from './split-storage';

const RETURNING = 'uagp.returning';
const AUTO_MARK = 'uagp.auto.at';

export type SessionState = 'loading' | 'signedOut' | 'signedIn' | 'error';

export interface Identity {
  subject: string;
  name: string;
  roles: string[];
  scopes: string[];
}

/** Reads one claim group from our OWN external access token (never an internal token, which the browser never receives). */
function payloadOf(token: string): Record<string, unknown> {
  try {
    const part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(atob(part.padEnd(Math.ceil(part.length / 4) * 4, '=')));
  } catch {
    return {};
  }
}

/**
 * Sign-in state for one application. Wraps the OAuth library: Authorization Code with PKCE, state and nonce validation, ID token signature check,
 * tokens in memory only, renewal by full-page reauthorization. There is no refresh token and no hidden frame.
 */
@Injectable({ providedIn: 'root' })
export class AuthSession {
  /** null in BFF mode: the OAuth library is not provided there, so it cannot be active */
  protected readonly oauth = inject(OAuthService, { optional: true }) as OAuthService;
  protected readonly settings = inject(SPA_SETTINGS);
  /** how this application authenticates: directly (PKCE, token in memory) or through the Gateway's BFF (server-side session) */
  readonly mode: 'spa' | 'bff' = 'spa';

  readonly state = signal<SessionState>('loading');
  readonly failure = signal<string | null>(null);
  readonly identity = signal<Identity | null>(null);
  readonly signedIn = computed(() => this.state() === 'signedIn');
  readonly appName = this.settings.appName;

  /** called once before the router starts: loads discovery and completes a sign-in when the URL carries a code */
  async init(): Promise<void> {
    this.oauth.setStorage(new SplitStorage());
    this.oauth.configure(createAuthConfig(this.settings));
    this.oauth.tokenValidationHandler = new JwksValidationHandler();
    this.oauth.events.subscribe((event) => {
      if (event instanceof OAuthErrorEvent) {
        // the library reports state/nonce/signature failures here; show a generic reason, never the event payload
        this.failure.set(event.type === 'invalid_nonce_in_state' ? 'The sign-in response did not match this browser session and was rejected.'
          : 'The sign-in could not be completed.');
      }
    });
    try {
      await this.oauth.loadDiscoveryDocumentAndTryLogin();
    } catch {
      this.state.set('error');
      this.failure.update((f) => f ?? 'The sign-in could not be completed.');
      return;
    }
    this.refreshState();
    if (this.state() === 'signedOut' && this.failure()) { this.state.set('error'); sessionStorage.removeItem(RETURNING); return; }
    // A reload (or an expired token) loses the in-memory token. If this tab was signed in, renew by a full-page authorization request: no interaction
    // while the central session lasts, no refresh token, no hidden frame. The marker holds no secret; the guard stops a redirect loop.
    if (this.state() === 'signedOut' && sessionStorage.getItem(RETURNING) === '1' && location.pathname !== '/callback') {
      const last = Number(sessionStorage.getItem(AUTO_MARK) ?? 0);
      if (Date.now() - last > 5000) { sessionStorage.setItem(AUTO_MARK, String(Date.now())); this.rememberRoute(); this.oauth.initCodeFlow(); }
    }
  }

  private refreshState(): void {
    if (this.hasValidToken()) {
      const claims = this.oauth.getIdentityClaims() ?? {};
      const payload = payloadOf(this.oauth.getAccessToken());
      this.identity.set({
        subject: String(claims['sub'] ?? payload['sub'] ?? ''),
        name: String(claims['name'] ?? claims['preferred_username'] ?? claims['sub'] ?? ''),
        roles: Array.isArray(payload['roles']) ? (payload['roles'] as string[]) : [],
        scopes: this.grantedScopes(),
      });
      this.state.set('signedIn');
      sessionStorage.setItem(RETURNING, '1');
    } else {
      this.identity.set(null);
      this.state.set('signedOut');
    }
  }

  private grantedScopes(): string[] {
    const granted = this.oauth.getGrantedScopes() as unknown;
    if (Array.isArray(granted)) return granted as string[];
    const scope = payloadOf(this.oauth.getAccessToken())['scope'];
    return Array.isArray(scope) ? (scope as string[]) : typeof scope === 'string' ? scope.split(' ') : [];
  }

  hasValidToken(): boolean {
    return this.oauth.hasValidAccessToken();
  }

  /** the external access token for the Gateway, or null. Used only by the API interceptor. */
  accessToken(): string | null {
    return this.hasValidToken() ? this.oauth.getAccessToken() : null;
  }

  hasScope(scope: string): boolean {
    return this.identity()?.scopes.includes(scope) ?? false;
  }

  hasRole(role: string): boolean {
    return this.identity()?.roles.includes(role) ?? false;
  }

  /**
   * The route to come back to after the full-page round trip. The library only keeps a route in an edge case, so it is recorded here, in the transient
   * session storage slot the library reads when it completes the sign-in. A sign-in page asks to return to its own "next" parameter, never elsewhere.
   */
  private rememberRoute(): void {
    const next = new URLSearchParams(location.search).get('next');
    const here = location.pathname + location.search;
    let target = here;
    if (location.pathname === '/login' || location.pathname === '/callback' || location.pathname === '/sign-in-error') {
      target = next && next.startsWith('/') && !next.startsWith('//') && !next.startsWith('/callback') && !next.startsWith('/login') ? next : '/';
    }
    sessionStorage.setItem('requested_route', target);
  }

  /** full-page authorization request with PKCE; the current route is kept for the return */
  signIn(federated = false): void {
    this.rememberRoute();
    if (federated) this.oauth.initCodeFlow(undefined, { idp: 'keycloak' });
    else this.oauth.initCodeFlow();
  }

  /** renewal and reauthentication are the same thing: no interaction while the central session lasts */
  reauthorize(): void {
    this.rememberRoute();
    this.oauth.initCodeFlow();
  }

  /** @internal used by LogoutService */
  get oauthService(): OAuthService {
    return this.oauth;
  }

  markSignedOut(): void {
    sessionStorage.removeItem(RETURNING);
    this.identity.set(null);
    this.state.set('signedOut');
  }
}
