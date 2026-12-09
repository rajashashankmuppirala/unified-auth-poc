import { Component, OnInit, inject, signal } from '@angular/core';
import { ApiClient, FlowLog, FlowVisualComponent, describeError } from 'shared';

interface DemoContext { requestId: string; mechanism: string; principalId: string; principalType: string; scopes: string[]; audience: string; actor: string | null; certificateBound: boolean; }

/** What the service saw, in sanitized form (FR-052). The browser holds only the external token; the internal token is never visible here. */
@Component({
  selector: 'app-architecture',
  imports: [FlowVisualComponent],
  template: `
    <section class="card" data-testid="architecture">
      <h1>How a request is handled</h1>
      <p class="muted">This page shows what the service established about your last call. It never shows a token.</p>
      @if (error()) { <div class="banner error" data-testid="architecture-error">{{ error() }}</div> }
      @if (context(); as c) {
        <dl class="kv" data-testid="demo-context">
          <dt>Authentication mechanism</dt><dd data-testid="ctx-mechanism">{{ c.mechanism }}</dd>
          <dt>Correlation id</dt><dd><code data-testid="ctx-request-id">{{ c.requestId }}</code></dd>
          <dt>Internal audience</dt><dd data-testid="ctx-audience">{{ c.audience }}</dd>
          <dt>Acting on your behalf</dt><dd data-testid="ctx-actor">{{ c.actor ?? 'nobody' }}</dd>
          <dt>Principal</dt><dd>{{ c.principalType }}</dd>
          <dt>Exchange outcome</dt><dd data-testid="ctx-exchange">{{ exchange() ?? 'not reported' }}</dd>
        </dl>
      }
      <button type="button" class="btn" (click)="load()" data-testid="architecture-reload">Call again</button>
    </section>
    <section class="card"><h2>The path of the request</h2><lib-flow-visual [signedIn]="true" [audience]="context()?.audience ?? null" /></section>
    <section class="card">
      <h2>Recent calls through the Gateway</h2>
      <table data-testid="flow-log"><thead><tr><th>Time</th><th>Call</th><th>Status</th><th>Correlation id</th><th>Exchange</th></tr></thead>
        <tbody>@for (e of log.entries(); track $index) { <tr><td>{{ e.at }}</td><td>{{ e.method }} {{ e.path }}</td><td>{{ e.status }}</td><td><code>{{ e.requestId }}</code></td><td>{{ e.exchange }}</td></tr> }
        @empty { <tr><td colspan="5" class="muted">No calls yet.</td></tr> }</tbody></table>
    </section>
  `,
})
export class ArchitectureComponent implements OnInit {
  private readonly api = inject(ApiClient);
  readonly log = inject(FlowLog);
  readonly context = signal<DemoContext | null>(null);
  readonly exchange = signal<string | null>(null);
  readonly error = signal<string | null>(null);

  ngOnInit(): void { this.load(); }

  load(): void {
    this.api.get<DemoContext>('/api/demo/context').subscribe({
      next: (r) => { this.context.set(r.body); this.exchange.set(r.headers.get('X-UAGP-Exchange')); this.error.set(null); },
      error: (e) => { const f = describeError(e); this.error.set(`${f.title}. ${f.message}`); },
    });
  }
}
