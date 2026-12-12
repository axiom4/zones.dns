import { Component, ElementRef, inject, input, output, signal, viewChild } from '@angular/core';
import { Api } from '../api/api';
import { dhcpInterfacesList } from '../api/functions';
import { DhcpInterface } from '../api/models';
import { interfaceNames, matchInterfaces, toggleName } from '../lib/dhcp-networks';
import { Ui } from '../services/ui';

/** The interfaces of a setting: a multiselect with a search box, over the ones the server has. */
@Component({
  selector: 'app-interface-picker',
  host: { '(document:click)': 'outside($event)' },
  template: `
<details #box class="ms" (toggle)="box.open && load()" (keydown.escape)="close($event)">
  <summary [id]="inputId()" [attr.aria-describedby]="describedBy()" [attr.aria-label]="label() + ': ' + (names().join(', ') || 'none')">
    @for (n of names(); track n) { <span class="ms-chip">{{ n }}</span> } @empty { <span class="soft">none</span> }
  </summary>
  <div class="ms-panel">
    <input type="search" placeholder="Search name or address" autocomplete="off" [attr.aria-label]="'Search ' + label()"
           (input)="q.set($any($event.target).value)" (keydown.enter)="$event.preventDefault()">
    <div class="ms-list" role="group" [attr.aria-label]="label()">
      @for (i of shown(); track i.name) {
        <label class="check">
          <input type="checkbox" [checked]="names().includes(i.name)" (change)="toggle(i.name)">
          <span class="ms-if">
            <b>{{ i.name }}@if (!i.up) {<span class="soft">{{ ' (down or not on this server)' }}</span>}</b>
            @for (a of i.addresses; track a) { <small>{{ a }}</small> }
          </span>
        </label>
      } @empty { <p class="soft">{{ q() ? 'No interface matches.' : 'No interfaces.' }}</p> }
    </div>
  </div>
</details>`,
})
export class InterfacePicker {
  private api = inject(Api);
  private ui = inject(Ui);
  private host = inject<ElementRef<HTMLElement>>(ElementRef);
  value = input('');
  label = input.required<string>();
  inputId = input.required<string>();
  describedBy = input<string>();
  valueChange = output<string>();
  private box = viewChild.required<ElementRef<HTMLDetailsElement>>('box');
  private found = signal<DhcpInterface[]>([]);
  q = signal('');

  names() { return interfaceNames(this.value()); }
  shown() { return matchInterfaces(this.found(), this.names(), this.q()); }
  toggle(name: string) { this.valueChange.emit(toggleName(this.names(), name).join(' ')); }
  load() { return this.ui.run(async () => this.found.set(await this.api.invoke(dhcpInterfacesList))); }
  outside(e: Event) { if (!this.host.nativeElement.contains(e.target as Node)) this.box().nativeElement.open = false; }
  close(e: Event) {
    if (!this.box().nativeElement.open) return;
    e.preventDefault();
    this.box().nativeElement.open = false;
    this.box().nativeElement.querySelector('summary')!.focus();
  }
}
