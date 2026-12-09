import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { apiInterceptor, isGatewayCall } from './api.interceptor';
import { AuthSession } from './auth.service';

describe('apiInterceptor', () => {
  let token: string | null;
  let reauthorizations: number;
  let http: HttpClient;
  let backend: HttpTestingController;

  beforeEach(() => {
    token = 'external-access-token';
    reauthorizations = 0;
    sessionStorage.clear();
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(withInterceptors([apiInterceptor])), provideHttpClientTesting(),
        { provide: AuthSession, useValue: { accessToken: () => token, reauthorize: () => { reauthorizations++; } } },
      ],
    });
    http = TestBed.inject(HttpClient);
    backend = TestBed.inject(HttpTestingController);
  });

  it('sends the access token to the Gateway API only', () => {
    http.get('/api/projects').subscribe();
    expect(backend.expectOne('/api/projects').request.headers.get('Authorization')).toBe('Bearer external-access-token');
    http.get('https://elsewhere.example/api/projects').subscribe();
    http.get('/assets/logo.svg').subscribe();
    expect(backend.expectOne('https://elsewhere.example/api/projects').request.headers.has('Authorization')).toBe(false);
    expect(backend.expectOne('/assets/logo.svg').request.headers.has('Authorization')).toBe(false);
    expect(isGatewayCall('/api/x')).toBe(true);
    expect(isGatewayCall('/apix')).toBe(false);
  });

  it('starts a full-page authorization request instead of calling when there is no valid token', () => {
    token = null;
    let completed = false;
    http.get('/api/projects').subscribe({ complete: () => (completed = true) });
    backend.expectNone('/api/projects');
    expect(reauthorizations).toBe(1);
    expect(completed).toBe(true);
  });

  it('a 401 from the Gateway starts one full-page authorization request', () => {
    let errored = false;
    http.get('/api/projects').subscribe({ error: () => (errored = true) });
    backend.expectOne('/api/projects').flush({}, { status: 401, statusText: 'Unauthorized' });
    expect(reauthorizations).toBe(1);
    expect(errored).toBe(false);                      // the page is leaving; no error is surfaced
  });

  it('a second 401 within seconds is shown as an error instead of looping', () => {
    http.get('/api/projects').subscribe({ error: () => undefined });
    backend.expectOne('/api/projects').flush({}, { status: 401, statusText: 'Unauthorized' });
    let status = 0;
    http.get('/api/projects').subscribe({ error: (e) => (status = e.status) });
    backend.expectOne('/api/projects').flush({}, { status: 401, statusText: 'Unauthorized' });
    expect(reauthorizations).toBe(1);
    expect(status).toBe(401);
  });

  it('other failures pass through untouched', () => {
    let status = 0;
    http.get('/api/projects').subscribe({ error: (e) => (status = e.status) });
    backend.expectOne('/api/projects').flush({}, { status: 403, statusText: 'Forbidden' });
    expect(status).toBe(403);
    expect(reauthorizations).toBe(0);
  });
});
