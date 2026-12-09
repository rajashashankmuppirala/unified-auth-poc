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
    // public client "spa-app-b": its own registration, its own origin, its own tokens and scopes; no client secret exists here
    { provide: SPA_SETTINGS, useValue: { clientId: 'spa-app-b', appName: 'Reports (App B)', scope: 'openid profile report:read report:generate' } },
    provideAppInitializer(() => inject(AuthSession).init()),
    provideRouter(routes),
  ],
};
