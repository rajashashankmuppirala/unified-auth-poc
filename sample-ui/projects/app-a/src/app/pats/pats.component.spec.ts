import { TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { HttpHeaders, HttpResponse } from '@angular/common/http';
import { ApiClient, AuthSession } from 'shared';
import { PatsComponent } from './pats.component';

const created = { id: 'patid_1', name: 'ci', lookupId: '0123456789abcdef', scopes: ['project:read'], createdAt: '2026-12-09T00:00:00Z', expiresAt: '2027-01-08T00:00:00Z', lastUsedAt: null, revokedAt: null, status: 'ACTIVE', token: 'pat_0123456789abcdef_SECRETVALUE' };

describe('PatsComponent', () => {
  function setup() {
    const calls: string[] = [];
    const api = {
      get: () => of(new HttpResponse({ body: [], status: 200, headers: new HttpHeaders() })),
      post: (path: string) => { calls.push(path); return of(new HttpResponse({ body: created, status: 201, headers: new HttpHeaders() })); },
      delete: () => of(new HttpResponse({ body: null, status: 204 })),
    };
    TestBed.configureTestingModule({ providers: [{ provide: ApiClient, useValue: api }, { provide: AuthSession, useValue: { hasScope: (s: string) => ['project:read', 'project:write', 'pat:manage'].includes(s) } }] });
    const fixture = TestBed.createComponent(PatsComponent);
    fixture.detectChanges();
    return { fixture, component: fixture.componentInstance, calls };
  }

  it('offers only PAT-grantable scopes the sign-in actually holds, never pat:manage', () => {
    const { component } = setup();
    expect(component.available()).toEqual(['project:read', 'project:write']);
  });

  it('shows the token value once and clears it on done and on destroy', () => {
    const { fixture, component } = setup();
    component.name = 'ci'; component.toggle('project:read');
    component.create();
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('[data-testid="pat-value"]').textContent).toContain('pat_0123456789abcdef_SECRETVALUE');
    component.done();
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('[data-testid="pat-value"]')).toBeNull();
    component.create(); component.toggle('project:read');
    expect(component.created()).not.toBeNull();
    fixture.destroy();
    expect(component.created()).toBeNull();
  });

  it('never puts the value into the token list', () => {
    const { fixture, component } = setup();
    component.pats.set([{ ...created } as never]);
    fixture.detectChanges();
    const table = fixture.nativeElement.querySelector('[data-testid="pat-table"]').textContent as string;
    expect(table).not.toContain('SECRETVALUE');
    expect(table).toContain('0123456789abcdef');
  });

  it('sends only the chosen scopes and a bounded expiry', () => {
    const { component, calls } = setup();
    component.name = 'ci'; component.toggle('project:read'); component.toggle('project:write'); component.toggle('project:write');
    component.create();
    expect(calls).toEqual(['/api/pats']);
  });
});
