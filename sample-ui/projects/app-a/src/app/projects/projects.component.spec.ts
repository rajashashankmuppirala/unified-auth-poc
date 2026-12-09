import { HttpHeaders, HttpResponse } from '@angular/common/http';
import { TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { ApiClient, AuthSession } from 'shared';
import { ProjectsComponent } from './projects.component';

const project = { id: 'prj-1', ownerId: 'usr_1', name: 'Alpha', description: '', visibility: 'PUBLISHED', status: 'ACTIVE', version: 1 };
const ok = <T>(body: T) => of(new HttpResponse({ body, status: 200, headers: new HttpHeaders() }));

function setup(scopes: string[], roles: string[]) {
  const posts: string[] = [];
  const api = {
    get: (path: string) => path.endsWith('/reports') ? ok([{ id: 'rpt-1', ownerId: 'usr_1', title: 'R', createdByActor: 'service-a' }]) : ok([project]),
    post: (path: string) => { posts.push(path); return ok(path.includes('rebuild') ? { rebuilt: 3, performedBy: 'service-a', principalType: 'machine' } : { id: 'rpt-2', ownerId: 'usr_1', title: 'T', createdByActor: 'service-a' }); },
  };
  TestBed.configureTestingModule({ providers: [{ provide: ApiClient, useValue: api }, { provide: AuthSession, useValue: { hasScope: (s: string) => scopes.includes(s), hasRole: (r: string) => roles.includes(r), identity: () => ({ subject: 'usr_1', name: 'alice' }) } }] });
  const fixture = TestBed.createComponent(ProjectsComponent);
  fixture.detectChanges();
  return { fixture, component: fixture.componentInstance, posts };
}

describe('ProjectsComponent service calls', () => {
  it('shows the acting service for a delegated report and never a token', () => {
    const { fixture, component } = setup(['project:read', 'project:write', 'report:read', 'report:generate'], ['USER']);
    component.generateReport(project as never);
    fixture.detectChanges();
    const text = fixture.nativeElement.querySelector('[data-testid=result-panel]').textContent as string;
    expect(text).toContain('service-a (on your behalf)');
    expect(text).toContain('alice');
    expect(text).not.toMatch(/eyJ|Bearer/);
  });

  it('offers the machine call only to an administrator and labels it as a machine identity', () => {
    const user = setup(['project:read', 'project:write', 'report:read'], ['USER']);
    expect(user.fixture.nativeElement.querySelector('[data-testid=admin-actions]')).toBeNull();
    TestBed.resetTestingModule();
    const admin = setup(['project:read', 'project:admin', 'report:read'], ['ADMIN']);
    admin.component.rebuild();
    admin.fixture.detectChanges();
    expect(admin.posts).toEqual(['/api/admin/projects/rebuild-reports']);
    expect(admin.fixture.nativeElement.querySelector('[data-testid=panel-subject]').textContent).toContain('nobody');
    expect(admin.fixture.nativeElement.querySelector('[data-testid=panel-actor]').textContent).toContain('machine');
  });

  it('hides report actions the sign-in lacks the permission for', () => {
    const { fixture } = setup(['project:read'], ['VIEWER']);
    expect(fixture.nativeElement.querySelector('[data-testid^=reports-]')).toBeNull();
    expect(fixture.nativeElement.querySelector('[data-testid^=generate-]')).toBeNull();
  });
});
