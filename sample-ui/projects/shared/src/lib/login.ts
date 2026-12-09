import { Component, inject } from '@angular/core';
import { ActivatedRoute, Router } from '@angular/router';
import { AuthSession } from './auth.service';

/** Sign-in choices: local (password at the Authorization Server) and federated (upstream OIDC provider). Both are full-page PKCE flows. */
@Component({
  selector: 'lib-login',
  template: `
    <section class="card narrow" data-testid="login">
      <h1>Sign in to {{ auth.appName }}</h1>
      <p class="muted">You are redirected to the central Authorization Server. This page never sees your password.</p>
      <div class="stack">
        <button type="button" class="btn primary" data-testid="signin-local" (click)="auth.signIn(false)">Sign in with a local account</button>
        <button type="button" class="btn" data-testid="signin-federated" (click)="auth.signIn(true)">Sign in with the upstream provider</button>
      </div>
      <p class="muted small">If you are already signed in to another application you will not be asked for credentials again.</p>
    </section>
  `,
})
export class LoginComponent {
  readonly auth = inject(AuthSession);
  constructor() {
    if (this.auth.signedIn()) {
      const next = inject(ActivatedRoute).snapshot.queryParamMap.get('next');
      inject(Router).navigateByUrl(next && next.startsWith('/') && !next.startsWith('//') && !next.startsWith('/callback') ? next : '/', { replaceUrl: true });
    }
  }
}

/** The redirect target. The library has already completed (or rejected) the sign-in before the router started. */
@Component({
  selector: 'lib-callback',
  template: `<section class="card narrow" data-testid="callback"><p>Completing sign-in&hellip;</p></section>`,
})
export class CallbackComponent {
  constructor() {
    const auth = inject(AuthSession);
    const router = inject(Router);
    if (auth.signedIn()) router.navigateByUrl(sessionStorage.getItem('requested_route') && sessionStorage.getItem('requested_route') !== '/callback' ? sessionStorage.getItem('requested_route')! : '/', { replaceUrl: true });
    else router.navigateByUrl('/sign-in-error', { replaceUrl: true });
  }
}
