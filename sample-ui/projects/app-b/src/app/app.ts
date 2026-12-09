import { Component } from '@angular/core';
import { RouterOutlet } from '@angular/router';
import { NavLink, ShellComponent } from 'shared';

@Component({
  selector: 'app-root',
  imports: [RouterOutlet, ShellComponent],
  template: `<lib-shell [links]="links"><router-outlet /></lib-shell>`,
})
export class App {
  protected readonly links: NavLink[] = [
    { label: 'Status', path: '/' },
    { label: 'Reports', path: '/reports', scope: 'report:read' },
  ];
}
