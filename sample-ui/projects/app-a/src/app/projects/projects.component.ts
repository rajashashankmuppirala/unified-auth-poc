import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ApiClient, AuthSession, describeError } from 'shared';

interface ReportRow { id: string; title: string; mine: boolean; actor: string | null; }
interface Panel { title: string; subject: string; actor: string; target: string; reports: ReportRow[]; note?: string; }
interface ReportDto { id: string; ownerId: string; title: string; createdByActor: string | null; }
interface Project { id: string; ownerId: string; name: string; description?: string; visibility: 'PRIVATE' | 'PUBLISHED'; status: 'ACTIVE' | 'ARCHIVED'; version: number; }

@Component({
  selector: 'app-projects',
  imports: [FormsModule],
  template: `
    <section class="card" data-testid="projects">
      <div class="row"><h1 class="grow">Projects</h1><button class="btn" type="button" (click)="load()" data-testid="reload-projects">Refresh</button></div>
      @if (notice(); as n) { <div class="banner" [class.success]="n.kind === 'ok'" [class.error]="n.kind === 'error'" data-testid="notice" role="status">{{ n.text }}</div> }
      @if (loading()) { <p class="muted">Loading&hellip;</p> }
      <table data-testid="project-table">
        <thead><tr><th>Name</th><th>Visibility</th><th>Status</th><th>Owner</th><th>Actions</th></tr></thead>
        <tbody>
          @for (p of projects(); track p.id) {
            <tr [attr.data-testid]="'project-' + p.id">
              <td><strong>{{ p.name }}</strong><br><small class="muted">{{ p.description }}</small></td>
              <td><span class="badge">{{ p.visibility }}</span></td>
              <td><span class="badge" [class.ok]="p.status === 'ACTIVE'" [class.warn]="p.status === 'ARCHIVED'">{{ p.status }}</span></td>
              <td>@if (mine(p)) { <span class="badge ok">you</span> } @else { <small class="muted">someone else</small> }</td>
              <td class="row">
                @if (canEdit(p)) { <button type="button" class="btn" (click)="edit(p)" [attr.data-testid]="'edit-' + p.id">Edit</button> }
                @if (canArchive(p)) { <button type="button" class="btn danger" (click)="archive(p)" [attr.data-testid]="'archive-' + p.id">Archive</button> }
                @if (canSeeReports()) { <button type="button" class="btn" (click)="showReports(p)" [attr.data-testid]="'reports-' + p.id">Reports</button> }
                @if (canGenerate(p)) { <button type="button" class="btn" (click)="generateReport(p)" [attr.data-testid]="'generate-' + p.id">Generate report</button> }
              </td>
            </tr>
          } @empty { <tr><td colspan="5" class="muted">No projects visible to you.</td></tr> }
        </tbody>
      </table>
      @if (!canWrite()) { <p class="muted small" data-testid="read-only">Your sign-in is read-only: creating and editing projects needs the <code>project:write</code> permission.</p> }
    </section>
    @if (panel(); as r) {
      <section class="card" data-testid="result-panel" aria-live="polite">
        <h2>{{ r.title }}</h2>
        <dl class="kv">
          <dt>Acting for</dt><dd data-testid="panel-subject">{{ r.subject }}</dd>
          <dt>Acting service</dt><dd data-testid="panel-actor">{{ r.actor }}</dd>
          <dt>Called</dt><dd>{{ r.target }}</dd>
        </dl>
        @if (r.reports.length) {
          <table data-testid="panel-reports"><thead><tr><th>Report</th><th>Owner</th><th>Created by service</th></tr></thead>
            <tbody>@for (x of r.reports; track x.id) { <tr><td>{{ x.title }}</td><td>{{ x.mine ? 'you' : 'someone else' }}</td><td>{{ x.actor ?? 'nobody (you did)' }}</td></tr> }</tbody></table>
        } @else if (r.note) { <p data-testid="panel-note">{{ r.note }}</p> }
        <p class="muted small">Only identities and results are shown. The service-to-service tokens are never sent to the browser.</p>
      </section>
    }
    @if (canRebuild()) {
      <section class="card" data-testid="admin-actions">
        <h2>Administration</h2>
        <p class="muted">Rebuild every report as a background job. Service A does this as itself (a machine identity), not on your behalf.</p>
        <button type="button" class="btn" (click)="rebuild()" data-testid="rebuild-reports">Rebuild reports (machine call)</button>
      </section>
    }
    @if (canWrite()) {
      <section class="card" data-testid="project-form">
        <h2>{{ editing() ? 'Edit project' : 'New project' }}</h2>
        <form class="grid" (ngSubmit)="save()">
          <label>Name <input name="name" [(ngModel)]="name" required maxlength="120" data-testid="project-name"></label>
          <label>Description <textarea name="description" [(ngModel)]="description" maxlength="2000" rows="2" data-testid="project-description"></textarea></label>
          <label>Visibility <select name="visibility" [(ngModel)]="visibility" data-testid="project-visibility"><option>PRIVATE</option><option>PUBLISHED</option></select></label>
          <div class="row"><button class="btn primary" type="submit" data-testid="project-save">{{ editing() ? 'Save changes' : 'Create project' }}</button>
            @if (editing()) { <button class="btn" type="button" (click)="reset()">Cancel</button> }</div>
        </form>
      </section>
    }
  `,
})
export class ProjectsComponent implements OnInit {
  private readonly api = inject(ApiClient);
  readonly auth = inject(AuthSession);
  readonly projects = signal<Project[]>([]);
  readonly loading = signal(false);
  readonly notice = signal<{ kind: 'ok' | 'error'; text: string } | null>(null);
  readonly editing = signal<Project | null>(null);
  readonly panel = signal<Panel | null>(null);
  readonly canWrite = computed(() => this.auth.hasScope('project:write'));
  name = ''; description = ''; visibility: 'PRIVATE' | 'PUBLISHED' = 'PRIVATE';

  ngOnInit(): void { this.load(); }

  mine(p: Project): boolean { return p.ownerId === this.auth.identity()?.subject; }
  canEdit(p: Project): boolean { return this.canWrite() && this.mine(p) && p.status === 'ACTIVE'; }
  canArchive(p: Project): boolean { return this.auth.hasScope('project:admin') && this.auth.hasRole('ADMIN') && p.status === 'ACTIVE'; }

  canSeeReports(): boolean { return this.auth.hasScope('report:read'); }
  canGenerate(p: Project): boolean { return this.auth.hasScope('report:generate') && this.auth.hasScope('project:write') && p.status === 'ACTIVE'; }
  canRebuild(): boolean { return this.auth.hasScope('project:admin') && this.auth.hasRole('ADMIN'); }

  private rows(list: ReportDto[]): ReportRow[] { return list.map((x) => ({ id: x.id, title: x.title, mine: x.ownerId === this.auth.identity()?.subject, actor: x.createdByActor })); }
  private me(): string { return this.auth.identity()?.name || 'you'; }

  /** Service A asks Service B for this project's reports ON YOUR BEHALF */
  showReports(p: Project): void {
    this.api.get<ReportDto[]>(`/api/projects/${p.id}/reports`).subscribe({
      next: (r) => this.panel.set({ title: `Reports of "${p.name}"`, subject: this.me(), actor: 'service-a (on your behalf)', target: 'Service B', reports: this.rows(r.body ?? []), note: 'No reports for this project yet.' }),
      error: (e) => this.fail(e),
    });
  }

  generateReport(p: Project): void {
    this.api.post<ReportDto>(`/api/projects/${p.id}/generate-report`).subscribe({
      next: (r) => { const x = r.body; this.panel.set({ title: `Report generated for "${p.name}"`, subject: this.me(), actor: 'service-a (on your behalf)', target: 'Service B', reports: x ? this.rows([x]) : [] }); this.ok('Report generated.'); },
      error: (e) => this.fail(e),
    });
  }

  /** Service A performs a background operation as ITSELF: no user is passed along */
  rebuild(): void {
    this.api.post<{ rebuilt: number; performedBy: string; principalType: string }>('/api/admin/projects/rebuild-reports').subscribe({
      next: (r) => this.panel.set({ title: 'Reports rebuilt', subject: 'nobody (a machine call carries no user)', actor: `${r.body?.performedBy} (${r.body?.principalType}, as itself)`, target: 'Service B', reports: [], note: `${r.body?.rebuilt} reports rebuilt.` }),
      error: (e) => this.fail(e),
    });
  }

  load(): void {
    this.loading.set(true);
    this.api.get<Project[]>('/api/projects').subscribe({
      next: (r) => { this.projects.set(r.body ?? []); this.loading.set(false); },
      error: (e) => { this.loading.set(false); this.fail(e); },
    });
  }

  edit(p: Project): void { this.editing.set(p); this.name = p.name; this.description = p.description ?? ''; this.visibility = p.visibility; }
  reset(): void { this.editing.set(null); this.name = ''; this.description = ''; this.visibility = 'PRIVATE'; }

  save(): void {
    const target = this.editing();
    const body = target ? { name: this.name, description: this.description, visibility: this.visibility, version: target.version } : { name: this.name, description: this.description, visibility: this.visibility };
    const call = target ? this.api.put<Project>(`/api/projects/${target.id}`, body) : this.api.post<Project>('/api/projects', body);
    call.subscribe({ next: () => { this.ok(target ? 'Project updated.' : 'Project created.'); this.reset(); this.load(); }, error: (e) => this.fail(e) });
  }

  archive(p: Project): void {
    this.api.post<Project>(`/api/admin/projects/${p.id}/archive`).subscribe({ next: () => { this.ok('Project archived.'); this.load(); }, error: (e) => this.fail(e) });
  }

  private ok(text: string): void { this.notice.set({ kind: 'ok', text }); }
  private fail(e: unknown): void { const f = describeError(e); this.notice.set({ kind: 'error', text: `${f.title}. ${f.message}` }); }
}
