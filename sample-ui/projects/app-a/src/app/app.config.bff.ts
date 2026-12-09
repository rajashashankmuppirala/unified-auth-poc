import { provideHttpClient, withInterceptors, withXsrfConfiguration } from '@angular/common/http';
import { ApplicationConfig, inject, provideAppInitializer, provideBrowserGlobalErrorListeners } from '@angular/core';
import { provideRouter } from '@angular/router';
import { AuthSession, BffAuthSession, BffLogoutService, LogoutService, SPA_SETTINGS, bffInterceptor } from 'shared';
import { environment } from '../environments/environment.bff';

import { routes } from './app.routes';

/**
 * BFF mode: replaces app.config.ts at build time (angular.json, configuration "bff"). There is NO OAuth client provider here, so the OAuth library is never created, and no client
 * id or secret exists in this bundle: the Gateway holds the confidential client. The session is a cookie, changes carry the XSRF token Angular reads from its cookie.
 */
export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    provideHttpClient(withInterceptors([bffInterceptor]), withXsrfConfiguration({ cookieName: 'XSRF-TOKEN', headerName: 'X-XSRF-TOKEN' })),
    { provide: SPA_SETTINGS, useValue: { clientId: 'none-in-bff-mode', appName: environment.appName, scope: '' } },
    { provide: AuthSession, useExisting: BffAuthSession },
    { provide: LogoutService, useExisting: BffLogoutService },
    provideAppInitializer(() => inject(AuthSession).init()),
    provideRouter(routes),
  ],
};
