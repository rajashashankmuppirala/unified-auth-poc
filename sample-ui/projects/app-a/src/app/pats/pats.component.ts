import { Component, OnDestroy, OnInit, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ApiClient, AuthSession, describeError } from 'shared';

interface Pat { id: string; name: string; lookupId: string; scopes: string[]; createdAt: string; expiresAt: string; lastUsedAt: string | null; revokedAt: string | null; status: 'ACTIVE' | 'EXPIRED' | 'REVOKED'; }
interface PatCreated extends Pat { token: string; }

/** scopes a PAT may ever carry (never pat:manage, identity:admin or report:system) */
const GRANTABLE = ['project:read', 'project:write', 'project:admin', 'report:read', 'report:generate', 'report:admin'];

@Component({
  selector: 'app-pats',
  imports: [FormsModule],
  template: `
    <section class="card" data-testid="pats">
      <h1>Personal access tokens</h1>
      <p class="muted">A token lets a script call the same API as you, with at most the permissions you choose here. It is shown once, when you create it.</p>
      @if (notice(); as n) { <div class="banner" [class.success]="n.kind === 'ok'" [class.error]="n.kind === 'error'" data-testid="notice" role="status">{{ n.text }}</div> }
      @if (created(); as c) {
        <div class="secret" data-testid="pat-once">
          <strong>Copy your token now. It will not be shown again.</strong>
          <p><code data-testid="pat-value">{{ c.token }}</code></p>
          <div class="row"><button type="button" class="btn" (click)="copy(c.token)" data-testid="pat-copy">{{ copied() ? 'Copied' : 'Copy' }}</button>
            <button type="button" class="btn primary" (click)="done()" data-testid="pat-done">I have saved it</button></div>
        </div>
      }
    </section>
    <section class="card">
      <h2>Create a token</h2>
      <form class="grid" (ngSubmit)="create()">
        <label>Name <input name="name" [(ngModel)]="name" required maxlength="80" data-testid="pat-name"></label>
        <div><strong>Permissions</strong>
          <div class="checks">
            @for (s of available(); track s) { <label><input type="checkbox" [checked]="chosen().has(s)" (change)="toggle(s)" [attr.data-testid]="'pat-scope-' + s"> {{ s }}</label> }
          </div>
        </div>
        <label>Expires in <select name="days" [(ngModel)]="days" data-testid="pat-days"><option [ngValue]="1">1 day</option><option [ngValue]="7">7 days</option><option [ngValue]="30">30 days (default)</option><option [ngValue]="90">90 days (maximum)</option></select></label>
        <div><button class="btn primary" type="submit" data-testid="pat-create" [disabled]="chosen().size === 0">Create token</button></div>
      </form>
    </section>
    <section class="card">
      <h2>Your tokens</h2>
      <table data-testid="pat-table">
        <thead><tr><th>Name</th><th>Reference</th><th>Permissions</th><th>Expires</th><th>Status</th><th></th></tr></thead>
        <tbody>
          @for (p of pats(); track p.id) {
            <tr [attr.data-testid]="'pat-row-' + p.name">
              <td>{{ p.name }}</td><td><code>{{ p.lookupId }}</code></td><td>@for (s of p.scopes; track s) { <span class="badge">{{ s }}</span> {{ ' ' }} }</td>
              <td>{{ p.expiresAt.substring(0, 10) }}</td>
              <td><span class="badge" [class.ok]="p.status === 'ACTIVE'" [class.bad]="p.status === 'REVOKED'" [class.warn]="p.status === 'EXPIRED'" data-testid="pat-status">{{ p.status }}</span></td>
              <td>@if (p.status === 'ACTIVE') { <button type="button" class="btn danger" (click)="revoke(p)" [attr.data-testid]="'pat-revoke-' + p.name">Revoke</button> }</td>
            </tr>
          } @empty { <tr><td colspan="6" class="muted">You have no tokens yet.</td></tr> }
        </tbody>
      </table>
    </section>
  `,
})
export class PatsComponent implements OnInit, OnDestroy {
  private readonly api = inject(ApiClient);
  private readonly auth = inject(AuthSession);
  readonly pats = signal<Pat[]>([]);
  readonly created = signal<PatCreated | null>(null);
  readonly copied = signal(false);
  readonly notice = signal<{ kind: 'ok' | 'error'; text: string } | null>(null);
  readonly chosen = signal<Set<string>>(new Set());
  name = ''; days = 30;

  /** only the PAT-grantable permissions this sign-in actually holds are offered */
  available(): string[] { return GRANTABLE.filter((s) => this.auth.hasScope(s)); }

  ngOnInit(): void { this.load(); }

  /** the one-time value never outlives this page */
  ngOnDestroy(): void { this.created.set(null); }

  toggle(scope: string): void {
    this.chosen.update((set) => { const next = new Set(set); if (next.has(scope)) next.delete(scope); else next.add(scope); return next; });
  }

  load(): void {
    this.api.get<Pat[]>('/api/pats').subscribe({ next: (r) => this.pats.set(r.body ?? []), error: (e) => this.fail(e) });
  }

  create(): void {
    const expiresAt = new Date(Date.now() + this.days * 86_400_000 - 60_000).toISOString();     // a minute inside the limit
    this.api.post<PatCreated>('/api/pats', { name: this.name, scopes: [...this.chosen()].sort(), expiresAt }).subscribe({
      next: (r) => { this.created.set(r.body); this.copied.set(false); this.name = ''; this.chosen.set(new Set()); this.notice.set({ kind: 'ok', text: 'Token created.' }); this.load(); },
      error: (e) => this.fail(e),
    });
  }

  async copy(token: string): Promise<void> {
    try { await navigator.clipboard.writeText(token); this.copied.set(true); } catch { this.notice.set({ kind: 'error', text: 'Copying was not allowed here. Select the value and copy it manually.' }); }
  }

  done(): void { this.created.set(null); }

  revoke(p: Pat): void {
    this.api.delete<void>(`/api/pats/${p.id}`).subscribe({ next: () => { this.notice.set({ kind: 'ok', text: `Token "${p.name}" revoked.` }); this.load(); }, error: (e) => this.fail(e) });
  }

  private fail(e: unknown): void { const f = describeError(e); this.notice.set({ kind: 'error', text: `${f.title}. ${f.message}` }); }
}
