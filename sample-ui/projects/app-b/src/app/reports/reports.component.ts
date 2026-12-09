import { Component, OnInit, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ApiClient, AuthSession, describeError } from 'shared';

interface Report { id: string; ownerId: string; projectId: string | null; title: string; content?: string; visibility: 'PRIVATE' | 'PUBLISHED'; createdByActor: string | null; }

@Component({
  selector: 'app-reports',
  imports: [FormsModule],
  template: `
    <section class="card" data-testid="reports">
      <div class="row"><h1 class="grow">Reports</h1><button class="btn" type="button" (click)="load()" data-testid="reload-reports">Refresh</button></div>
      @if (notice(); as n) { <div class="banner" [class.success]="n.kind === 'ok'" [class.error]="n.kind === 'error'" data-testid="notice" role="status">{{ n.text }}</div> }
      <table data-testid="report-table">
        <thead><tr><th>Title</th><th>Visibility</th><th>Owner</th><th>Project</th></tr></thead>
        <tbody>
          @for (r of reports(); track r.id) {
            <tr [attr.data-testid]="'report-' + r.id"><td><strong>{{ r.title }}</strong><br><small class="muted">{{ r.content }}</small></td>
              <td><span class="badge">{{ r.visibility }}</span></td>
              <td>@if (r.ownerId === auth.identity()?.subject) { <span class="badge ok">you</span> } @else { <small class="muted">someone else</small> }</td>
              <td><small class="muted">{{ r.projectId ?? '' }}</small></td></tr>
          } @empty { <tr><td colspan="4" class="muted">No reports visible to you.</td></tr> }
        </tbody>
      </table>
      @if (!canGenerate()) { <p class="muted small" data-testid="read-only">Your sign-in is read-only: generating reports needs the <code>report:generate</code> permission.</p> }
    </section>
    @if (canGenerate()) {
      <section class="card" data-testid="report-form">
        <h2>Generate a report</h2>
        <form class="grid" (ngSubmit)="generate()">
          <label>Title <input name="title" [(ngModel)]="title" required maxlength="160" data-testid="report-title"></label>
          <label>Project reference (optional) <input name="project" [(ngModel)]="projectId" maxlength="20" data-testid="report-project"></label>
          <div><button class="btn primary" type="submit" data-testid="report-generate">Generate</button></div>
        </form>
      </section>
    }
  `,
})
export class ReportsComponent implements OnInit {
  private readonly api = inject(ApiClient);
  readonly auth = inject(AuthSession);
  readonly reports = signal<Report[]>([]);
  readonly notice = signal<{ kind: 'ok' | 'error'; text: string } | null>(null);
  title = ''; projectId = '';

  ngOnInit(): void { this.load(); }
  canGenerate(): boolean { return this.auth.hasScope('report:generate'); }

  load(): void {
    this.api.get<Report[]>('/api/reports').subscribe({ next: (r) => this.reports.set(r.body ?? []), error: (e) => this.fail(e) });
  }

  generate(): void {
    const body: Record<string, string> = { title: this.title };
    if (this.projectId.trim()) body['projectId'] = this.projectId.trim();
    this.api.post<Report>('/api/reports/generate', body).subscribe({
      next: () => { this.notice.set({ kind: 'ok', text: 'Report generated.' }); this.title = ''; this.projectId = ''; this.load(); },
      error: (e) => this.fail(e),
    });
  }

  private fail(e: unknown): void { const f = describeError(e); this.notice.set({ kind: 'error', text: `${f.title}. ${f.message}` }); }
}
