import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { ApplicationConfig, inject, provideAppInitializer, provideBrowserGlobalErrorListeners } from '@angular/core';
import { provideRouter } from '@angular/router';
import { provideOAuthClient } from 'angular-oauth2-oidc';
import { AuthSession, SPA_SETTINGS, apiInterceptor } from 'shared';

import { routes } from './app.routes';

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    provideHttpClient(withInterceptors([apiInterceptor])),
    provideOAuthClient(),
    // public client "spa-app-a": no client secret exists in this application
    { provide: SPA_SETTINGS, useValue: { clientId: 'spa-app-a', appName: 'Projects (App A)', scope: 'openid profile project:read project:write project:admin report:read report:generate pat:manage' } },
    // completes or rejects a sign-in (code in the URL) BEFORE the router starts
    provideAppInitializer(() => inject(AuthSession).init()),
    provideRouter(routes),
  ],
};
