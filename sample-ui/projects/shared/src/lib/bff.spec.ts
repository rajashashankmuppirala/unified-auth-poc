import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { AuthSession } from './auth.service';
import { BffAuthSession, bffInterceptor } from './bff';
import { SPA_SETTINGS } from './oauth.config';

describe('BFF mode', () => {
  function setup() {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(withInterceptors([bffInterceptor])), provideHttpClientTesting(),
        { provide: SPA_SETTINGS, useValue: { clientId: 'none', appName: 'x', scope: '' } }, { provide: AuthSession, useExisting: BffAuthSession }],
    });
    return { session: TestBed.inject(AuthSession) as BffAuthSession, backend: TestBed.inject(HttpTestingController), http: TestBed.inject(HttpClient) };
  }

  it('is signed in from the session status alone and never holds a token', async () => {
    const { session, backend } = setup();
    const init = session.init();
    backend.expectOne('/bff/session').flush({ authenticated: true, userId: 'usr_1', displayName: 'Alice', scopes: ['project:read'], roles: ['USER'] });
    await init;
    expect(session.mode).toBe('bff');
    expect(session.signedIn()).toBe(true);
    expect(session.identity()?.scopes).toEqual(['project:read']);
    expect(session.accessToken()).toBeNull();
    expect(session.hasValidToken()).toBe(false);
  });

  it('an anonymous session is signed out', async () => {
    const { session, backend } = setup();
    const init = session.init();
    backend.expectOne('/bff/session').flush({ authenticated: false });
    await init;
    expect(session.state()).toBe('signedOut');
  });

  it('sends API calls to the session namespace without any Authorization header', () => {
    const { http, backend } = setup();
    http.get('/api/projects').subscribe();
    const req = backend.expectOne('/ui-api/projects');
    expect(req.request.headers.has('Authorization')).toBe(false);
    http.get('/assets/x.svg').subscribe();
    backend.expectOne('/assets/x.svg');
  });

  it('never writes anything to storage on its own', async () => {
    const { session, backend } = setup();
    sessionStorage.clear(); localStorage.clear();
    const init = session.init();
    backend.expectOne('/bff/session').flush({ authenticated: true, userId: 'usr_1', scopes: [], roles: [] });
    await init;
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });
});
