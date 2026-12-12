import { Component, ElementRef, inject, input, output, signal, viewChild } from '@angular/core';
import { Api } from '../api/api';
import { dhcpInterfacesList } from '../api/functions';
import { DhcpInterface } from '../api/models';
import { Ui } from '../services/ui';

/** The interfaces of a setting, chosen in a popup from the ones the server has. */
@Component({
  selector: 'app-interface-picker',
  template: `
<div class="if-pick">
  <output [id]="inputId()">{{ value() || 'none' }}</output>
  <button class="ghost" type="button" (click)="open()" [attr.aria-describedby]="describedBy()" [attr.aria-label]="'Choose ' + label()">Choose…</button>
</div>
<dialog #dlg class="confirm form-dialog" [attr.aria-labelledby]="inputId() + '-t'">
  <h3 [id]="inputId() + '-t'">{{ label() }}</h3>
  @for (i of rows(); track i.name) {
    <label class="check">
      <input type="checkbox" [checked]="picked().has(i.name)" (change)="toggle(i.name)">
      <b>{{ i.name }}</b> <span class="soft">{{ i.addresses.join(', ') }}{{ i.up ? '' : ' (down or not on this server)' }}</span>
    </label>
  } @empty { <p class="soft">No interfaces.</p> }
  <div class="actions">
    <button class="ghost" type="button" (click)="dlg.close()">Cancel</button>
    <button class="primary" type="button" (click)="apply()">Use these</button>
  </div>
</dialog>`,
})
export class InterfacePicker {
  private api = inject(Api);
  private ui = inject(Ui);
  value = input('');
  label = input.required<string>();
  inputId = input.required<string>();
  describedBy = input<string>();
  valueChange = output<string>();
  private dlg = viewChild.required<ElementRef<HTMLDialogElement>>('dlg');
  rows = signal<DhcpInterface[]>([]);
  picked = signal(new Set<string>());

  private names() { return String(this.value() ?? '').split(/[\s,;]+/).filter(Boolean); }

  open() {
    return this.ui.run(async () => {
      const found = await this.api.invoke(dhcpInterfacesList);
      const chosen = this.names(), missing = chosen.filter(n => !found.some(i => i.name === n)); // still listed, so it can be unticked
      this.rows.set([...found, ...missing.map(name => ({ name, up: false, addresses: [] }))]);
      this.picked.set(new Set(chosen));
      this.dlg().nativeElement.showModal();
    });
  }
  toggle(name: string) {
    const next = new Set(this.picked());
    if (!next.delete(name)) next.add(name);
    this.picked.set(next);
  }
  apply() {
    this.valueChange.emit(this.rows().map(i => i.name).filter(n => this.picked().has(n)).join(' '));
    this.dlg().nativeElement.close();
  }
}
