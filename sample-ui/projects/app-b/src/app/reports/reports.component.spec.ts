import { HttpHeaders, HttpResponse } from '@angular/common/http';
import { TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { ApiClient, AuthSession } from 'shared';
import { ReportsComponent } from './reports.component';

const reports = [{ id: 'rpt-1', ownerId: 'usr_1', projectId: null, title: 'Quarterly', visibility: 'PUBLISHED', createdByActor: null }];

function setup(scopes: string[]) {
  const posts: unknown[] = [];
  const api = {
    get: () => of(new HttpResponse({ body: reports, status: 200, headers: new HttpHeaders() })),
    post: (_p: string, body: unknown) => { posts.push(body); return of(new HttpResponse({ body: reports[0], status: 201, headers: new HttpHeaders() })); },
  };
  TestBed.configureTestingModule({ providers: [{ provide: ApiClient, useValue: api }, { provide: AuthSession, useValue: { hasScope: (s: string) => scopes.includes(s), identity: () => ({ subject: 'usr_1' }) } }] });
  const fixture = TestBed.createComponent(ReportsComponent);
  fixture.detectChanges();
  return { fixture, posts };
}

describe('ReportsComponent', () => {
  it('lists reports and offers generation only with report:generate', () => {
    const writer = setup(['report:read', 'report:generate']);
    expect(writer.fixture.nativeElement.querySelector('[data-testid="report-rpt-1"]')).not.toBeNull();
    expect(writer.fixture.nativeElement.querySelector('[data-testid="report-form"]')).not.toBeNull();
  });

  it('a read-only sign-in sees no form and an explanation', () => {
    TestBed.resetTestingModule();
    const { fixture } = setup(['report:read']);
    expect(fixture.nativeElement.querySelector('[data-testid="report-form"]')).toBeNull();
    expect(fixture.nativeElement.querySelector('[data-testid="read-only"]').textContent).toContain('report:generate');
  });

  it('generating sends the title and trims an empty project reference away', () => {
    TestBed.resetTestingModule();
    const { fixture, posts } = setup(['report:read', 'report:generate']);
    fixture.componentInstance.title = 'Monthly';
    fixture.componentInstance.generate();
    expect(posts).toEqual([{ title: 'Monthly' }]);
  });
});
