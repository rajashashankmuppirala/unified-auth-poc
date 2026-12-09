import { inject } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';
import { AuthSession } from './auth.service';

/** a route that needs a signed-in user; the requested route is kept by the library for the return */
export const authGuard: CanActivateFn = (_route, state) => {
  const auth = inject(AuthSession);
  if (auth.signedIn()) return true;
  return inject(Router).createUrlTree(['/login'], { queryParams: { next: state.url } });
};

/** a route that needs a scope; without it the user sees the denied screen, not an error */
export function requireScope(scope: string): CanActivateFn {
  return () => {
    const auth = inject(AuthSession);
    if (!auth.signedIn()) return inject(Router).createUrlTree(['/login']);
    return auth.hasScope(scope) ? true : inject(Router).createUrlTree(['/denied'], { queryParams: { need: scope } });
  };
}
