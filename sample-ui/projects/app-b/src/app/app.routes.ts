import { Routes } from '@angular/router';
import { CallbackComponent, DeniedComponent, LoginComponent, NotFoundComponent, SignInErrorComponent, authGuard, requireScope } from 'shared';

export const routes: Routes = [
  { path: 'login', component: LoginComponent },
  { path: 'callback', component: CallbackComponent },
  { path: 'sign-in-error', component: SignInErrorComponent },
  { path: 'denied', component: DeniedComponent },
  { path: '', pathMatch: 'full', canActivate: [authGuard], loadComponent: () => import('./status/status.component').then((m) => m.StatusComponent) },
  { path: 'reports', canActivate: [authGuard, requireScope('report:read')], loadComponent: () => import('./reports/reports.component').then((m) => m.ReportsComponent) },
  { path: '**', component: NotFoundComponent },
];
