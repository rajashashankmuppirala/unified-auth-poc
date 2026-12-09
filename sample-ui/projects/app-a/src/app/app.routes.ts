import { Routes } from '@angular/router';
import { CallbackComponent, DeniedComponent, LoginComponent, NotFoundComponent, SignInErrorComponent, authGuard, requireScope } from 'shared';

export const routes: Routes = [
  { path: 'login', component: LoginComponent },
  { path: 'callback', component: CallbackComponent },
  { path: 'sign-in-error', component: SignInErrorComponent },
  { path: 'denied', component: DeniedComponent },
  { path: '', pathMatch: 'full', canActivate: [authGuard], loadComponent: () => import('./status/status.component').then((m) => m.StatusComponent) },
  { path: 'projects', canActivate: [authGuard, requireScope('project:read')], loadComponent: () => import('./projects/projects.component').then((m) => m.ProjectsComponent) },
  { path: 'pats', canActivate: [authGuard, requireScope('pat:manage')], loadComponent: () => import('./pats/pats.component').then((m) => m.PatsComponent) },
  { path: 'architecture', canActivate: [authGuard], loadComponent: () => import('./architecture/architecture.component').then((m) => m.ArchitectureComponent) },
  { path: '**', component: NotFoundComponent },
];
