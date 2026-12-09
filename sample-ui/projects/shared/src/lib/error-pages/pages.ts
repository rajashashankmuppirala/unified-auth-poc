import { Component, inject } from '@angular/core';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { AuthSession } from '../auth.service';

@Component({
  selector: 'lib-denied',
  imports: [RouterLink],
  template: `
    <section class="card narrow" data-testid="denied">
      <h1>Not permitted</h1>
      <p>This sign-in does not include the permission needed for this page.</p>
      @if (need) { <p class="muted">Required permission: <code>{{ need }}</code></p> }
      <p class="muted">What you can do depends on your role. Ask an administrator if you think this is wrong.</p>
      <a routerLink="/" class="btn">Back to the start</a>
    </section>
  `,
})
export class DeniedComponent {
  readonly need = inject(ActivatedRoute).snapshot.queryParamMap.get('need');
}

@Component({
  selector: 'lib-not-found',
  imports: [RouterLink],
  template: `<section class="card narrow" data-testid="not-found"><h1>Page not found</h1><p>There is nothing at this address.</p><a routerLink="/" class="btn">Back to the start</a></section>`,
})
export class NotFoundComponent {}

@Component({
  selector: 'lib-sign-in-error',
  imports: [],
  template: `
    <section class="card narrow" data-testid="sign-in-error">
      <h1>Sign-in stopped</h1>
      <p>{{ auth.failure() ?? 'The sign-in could not be completed.' }}</p>
      <p class="muted">Nothing was stored. Start again from the sign-in page.</p>
      <a href="/login" class="btn">Back to sign-in</a>
    </section>
  `,
})
export class SignInErrorComponent {
  readonly auth = inject(AuthSession);
}
