import { Component, input } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Network, parseNetworks, setField, writeNetworks } from '../lib/dhcp-networks';
import { SettingField, SettingsFields } from './settings-fields';

const MAIN: SettingField[] = [
  { key: 'interface', kind: 'interfaces', label: 'Interface', help: 'The interface of this server on that network. Empty: the network is reached through a relay.' },
  { key: 'server', label: 'This server’s address there', ph: 'e.g. 192.168.100.1', help: 'Needed with an interface; inside the network.' },
  { key: 'network', label: 'Network', ph: 'e.g. 192.168.100.0/24', help: 'Address/length. Required.' },
  { key: 'range', label: 'Addresses to hand out', ph: 'e.g. 192.168.100.10-192.168.100.99', help: 'First-last, inside the network. Required.' },
  { key: 'router', label: 'Gateway', ph: 'e.g. 192.168.100.1', help: 'Empty: none sent.' },
  { key: 'dns', label: 'DNS servers for clients', ph: 'empty: as in the basics', help: 'Separated by spaces or commas.' },
];
const MORE: SettingField[] = [
  { key: 'domain', label: 'Local domain', ph: 'empty: as in the basics', help: 'Devices get names like nas.lan.' },
  { key: 'lease', kind: 'number', min: 60, label: 'Lease time (seconds)', ph: 'empty: as in the basics', help: 'At least 60.' },
  { key: 'search', label: 'Search domains', ph: 'empty: as in the basics', help: 'Separated by spaces.' },
  { key: 'ntp', label: 'Time servers', ph: 'empty: as in the basics', help: 'Separated by spaces or commas.' },
  { key: 'mtu', kind: 'number', min: 0, max: 65535, label: 'Packet size', term: 'MTU', ph: 'empty: as in the basics', help: '68 to 65535.' },
  { key: 'routes', label: 'Extra routes', ph: 'e.g. 10.0.0.0/8=192.168.100.254', help: 'network/length=gateway, separated by spaces.' },
  { key: 'boot_server', label: 'Boot server', ph: 'empty: as in the basics', help: 'TFTP server for network boot.' },
  { key: 'boot_file', label: 'Boot file', ph: 'empty: as in the basics', help: 'File loaded from the boot server.' },
];

/** One form per network of DHCP_SUBNETS, in place of its JSON. */
@Component({
  selector: 'app-dhcp-networks',
  imports: [FormsModule, SettingsFields],
  template: `
@if (list(); as nets) {
  @for (n of nets; track $index; let i = $index) {
    <fieldset class="group">
      <legend>Network {{ i + 1 }}@if (n['network']) { : {{ n['network'] }} }</legend>
      <app-settings-fields [prefix]="'net' + i" [fields]="main" [model]="proxy(i)" />
      <details>
        <summary>More options</summary>
        <app-settings-fields [prefix]="'net' + i" [fields]="more" [model]="proxy(i)" />
      </details>
      <button class="ghost" type="button" (click)="remove(i)" [attr.aria-label]="'Remove network ' + (i + 1)">Remove</button>
    </fieldset>
  }
  <div><button class="ghost" type="button" (click)="add()">Add a network</button></div>
} @else {
  <p class="bad">The saved list is not valid: correct it here.</p>
  <textarea rows="6" spellcheck="false" aria-label="Other networks (JSON)" [ngModel]="model()['DHCP_SUBNETS']" (ngModelChange)="model()['DHCP_SUBNETS'] = $event"
            [ngModelOptions]="{ standalone: true }"></textarea>
}
@if (error()) { <p class="bad">{{ error() }}</p> }`,
})
export class DhcpNetworks {
  model = input.required<Record<string, any>>();
  error = input<string>();
  readonly main = MAIN;
  readonly more = MORE;
  private proxies: Record<string, any>[] = [];

  list() { return parseNetworks(this.model()['DHCP_SUBNETS']); }
  private write(list: Network[]) { this.model()['DHCP_SUBNETS'] = writeNetworks(list); }
  add() { this.write([...this.list()!, {}]); }
  remove(i: number) { this.write(this.list()!.filter((_, j) => j !== i)); }

  /** app-settings-fields reads and assigns model[key]: this object does both on entry i of the setting. */
  proxy(i: number) {
    return this.proxies[i] ??= new Proxy({} as Record<string, any>, {
      get: (_, key: string) => this.list()?.[i]?.[key] ?? '',
      set: (_, key: string, value) => { this.write(setField(this.list()!, i, key, value)); return true; },
    });
  }
}
