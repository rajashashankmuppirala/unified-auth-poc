import { Component, computed, inject, input } from '@angular/core';
import { FlowLog } from './flow-log';

/**
 * Sanitized security-flow visualization (FR-052). It explains the path of a request and shows what the browser really observed (status,
 * correlation id, exchange outcome). It never shows a token, a claim set or any secret, and the internal token is never available here.
 */
@Component({
  selector: 'lib-flow-visual',
  template: `
    <ol class="flow" data-testid="flow-steps">
      @for (step of steps(); track step.title) {
        <li [class.done]="step.done">
          <span class="dot"></span>
          <div><strong>{{ step.title }}</strong><small>{{ step.detail }}</small></div>
        </li>
      }
    </ol>
  `,
})
export class FlowVisualComponent {
  private readonly log = inject(FlowLog);
  readonly signedIn = input(false);
  readonly audience = input<string | null>(null);

  readonly steps = computed(() => {
    const last = this.log.entries()[0];
    const exchange = last?.exchange ?? null;
    return [
      { title: '1. Browser to the Authorization Server', detail: 'Authorization Code with PKCE (S256), state and nonce; no client secret', done: this.signedIn() },
      { title: '2. Sign-in', detail: 'Local password or the upstream provider; one central session for every application', done: this.signedIn() },
      { title: '3. Code returned, token received', detail: 'The access token is held in memory only; no refresh token', done: this.signedIn() },
      { title: '4. Browser to the Gateway', detail: 'The external access token is sent only to /api on the Gateway', done: !!last },
      { title: '5. Gateway to the Authorization Server', detail: exchange ? `Exchanged for a short-lived internal token (${exchange})` : 'The Gateway exchanges the credential; the browser never sees the result', done: !!exchange },
      { title: '6. Service validates', detail: this.audience() ? `The service for audience ${this.audience()} checks signature, audience and caller, then applies its own rules` : 'The service validates the internal token and applies its own rules', done: !!this.audience() },
    ];
  });
}
