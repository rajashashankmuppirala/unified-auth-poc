import { Component, inject } from '@angular/core';
import { AuthSession } from './auth.service';

/**
 * A visible statement of HOW this page authenticates, with the way to the other mode (T162, FR-051). The two modes are the same application on two host names, so the
 * browser separates their storage and cookies. Static text only: nothing here depends on a token.
 */
@Component({
  selector: 'lib-mode-banner',
  template: `
    <div class="banner-mode" [class.bff]="auth.mode === 'bff'" data-testid="mode-banner" role="note">
      @if (auth.mode === 'bff') {
        <strong data-testid="mode-name">BFF mode</strong>
        <span>Server-side session. The browser holds only an HttpOnly cookie: no OAuth token, no refresh token. CSRF token required for changes.</span>
        <a [href]="other()" data-testid="mode-switch">Compare with direct SPA mode</a>
      } @else {
        <strong data-testid="mode-name">Direct SPA mode</strong>
        <span>Authorization Code with PKCE in the browser. The access token lives in memory only; renewal is a full-page request.</span>
        <a [href]="other()" data-testid="mode-switch">Compare with BFF mode</a>
      }
    </div>
  `,
})
export class ModeBannerComponent {
  readonly auth = inject(AuthSession);
  other(): string {
    const here = window.location.origin;
    return (this.auth.mode === 'bff' ? here.replace('bff.', 'app-a.') : here.replace('app-a.', 'bff.')) + '/';
  }
}
