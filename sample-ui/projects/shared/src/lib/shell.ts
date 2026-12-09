import { Component, inject, input } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';
import { AuthSession } from './auth.service';
import { LogoutService } from './logout.service';
import { ModeBannerComponent } from './mode-banner';

export interface NavLink { label: string; path: string; scope?: string }

/** Application frame: brand, navigation limited to what the user may open, identity chip, and the two logout levels. */
@Component({
  selector: 'lib-shell',
  imports: [RouterLink, RouterLinkActive, ModeBannerComponent],
  template: `
    <lib-mode-banner />
    <header class="topbar">
      <a routerLink="/" class="brand"><span class="logo">U</span> {{ auth.appName }}</a>
      <nav aria-label="Main">
        @for (link of visibleLinks(); track link.path) {
          <a [routerLink]="link.path" routerLinkActive="active" [attr.data-testid]="'nav-' + link.path.replace('/', '')">{{ link.label }}</a>
        }
      </nav>
      <div class="who">
        @if (auth.signedIn()) {
          <span class="chip" data-testid="identity-chip">{{ auth.identity()?.name }}</span>
          @if (auth.mode === 'bff') {
            <button type="button" class="btn ghost" data-testid="logout-bff" (click)="logout.logoutApplication()" title="Ends the server-side session, revokes its tokens, and ends your single sign-on session">Sign out</button>
          } @else {
            <button type="button" class="btn ghost" data-testid="logout-app" (click)="logout.logoutApplication()" title="Revokes this application's token; your single sign-on session stays">Sign out of this app</button>
            <button type="button" class="btn ghost" data-testid="logout-central" (click)="logout.logoutCentral()" title="Ends your single sign-on session. Tokens already issued expire within 5 minutes.">Sign out everywhere</button>
          }
        } @else {
          <a routerLink="/login" class="btn">Sign in</a>
        }
      </div>
    </header>
    <main class="page"><ng-content /></main>
    <footer class="foot">Unified Authentication Gateway POC &middot; development certificates and data only</footer>
  `,
})
export class ShellComponent {
  readonly auth = inject(AuthSession);
  readonly logout = inject(LogoutService);
  readonly links = input<NavLink[]>([]);
  visibleLinks() { return this.links().filter((l) => !l.scope || this.auth.hasScope(l.scope)); }
}
