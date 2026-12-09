import { InjectionToken } from '@angular/core';
import { AuthConfig } from 'angular-oauth2-oidc';

/** The Authorization Server's canonical issuer (the only third-party origin the apps talk to). */
export const AUTHORITY = 'http://auth.uagp.localhost:9100';

export interface SpaSettings {
  /** registered public client, such as spa-app-a */
  clientId: string;
  /** scopes this application asks for; the server narrows them to the signed-in user's permissions */
  scope: string;
  /** display name */
  appName: string;
}

export const SPA_SETTINGS = new InjectionToken<SpaSettings>('SPA_SETTINGS');

/**
 * Authorization Code with PKCE, public client: there is NO client secret anywhere in the application (FR-003, ADR-0010).
 * The library validates state, the ID token nonce, issuer, audience and signature. No refresh token is requested (offline_access is never asked),
 * no silent (hidden-frame) renewal is configured, and sessionChecksEnabled stays off.
 */
export function createAuthConfig(settings: SpaSettings, origin: string = window.location.origin): AuthConfig {
  return {
    issuer: AUTHORITY,
    clientId: settings.clientId,
    redirectUri: `${origin}/callback`,
    postLogoutRedirectUri: `${origin}/`,
    responseType: 'code',
    scope: settings.scope,
    disablePKCE: false,
    useSilentRefresh: false,
    sessionChecksEnabled: false,
    showDebugInformation: false,
    strictDiscoveryDocumentValidation: true,
    skipIssuerCheck: false,
    requireHttps: false,
    preserveRequestedRoute: true,
    clearHashAfterLogin: false,
    // the public-client revocation endpoint accepts client_id alone (RFC 7009 section 2.1)
    customQueryParams: undefined,
  };
}
