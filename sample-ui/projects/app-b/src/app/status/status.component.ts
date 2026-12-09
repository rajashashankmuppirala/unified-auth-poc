import { Component, inject } from '@angular/core';
import { AuthSession, FlowVisualComponent } from 'shared';

@Component({
  selector: 'app-status',
  imports: [FlowVisualComponent],
  template: `
    <section class="card" data-testid="status">
      <h1>You are signed in</h1>
      @if (auth.identity(); as who) {
        <dl class="kv">
          <dt>Name</dt><dd data-testid="status-name">{{ who.name }}</dd>
          <dt>Account id</dt><dd><code>{{ who.subject }}</code></dd>
          <dt>Role</dt><dd data-testid="status-roles">{{ who.roles.join(', ') || 'none' }}</dd>
          <dt>Permissions in this sign-in</dt>
          <dd data-testid="status-scopes">@for (s of who.scopes; track s) { <span class="badge ok">{{ s }}</span> {{ ' ' }} }</dd>
        </dl>
      }
      <p class="muted small">This application has its own registration: it can only ask for report permissions, whatever your role allows elsewhere.</p>
      <div class="row"><a class="btn primary" href="/reports">Reports</a> <a class="btn" [href]="other()" data-testid="open-app-a">Open the projects application (single sign-on)</a></div>
    </section>
    <section class="card"><h2>How you got here</h2><lib-flow-visual [signedIn]="true" /></section>
  `,
})
export class StatusComponent {
  readonly auth = inject(AuthSession);
  other(): string { return window.location.origin.replace('app-b.', 'app-a.') + '/'; }
}
