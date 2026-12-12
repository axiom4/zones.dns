/** DHCP_SUBNETS (a JSON list, one object per network) as the form of the DHCP settings edits it. */
export type Network = Record<string, string | number>;

/** The list in the setting, or null when it is not a list of objects (then the form cannot show it). */
export function parseNetworks(json: string | undefined): Network[] | null {
  if (!json?.trim()) return [];
  try {
    const list = JSON.parse(json);
    return Array.isArray(list) && list.every(n => n && typeof n === 'object' && !Array.isArray(n)) ? list : null;
  } catch { return null; }
}

/** An empty list is an empty setting, so adding a network and removing it is no change. */
export const writeNetworks = (list: Network[]) => (list.length ? JSON.stringify(list) : '');

/** A cleared field leaves the entry (the server then uses its default); keys the form has no field for stay. */
export function setField(list: Network[], i: number, key: string, value: string | number | null): Network[] {
  return list.map((n, j) => {
    if (j !== i) return n;
    const { [key]: _, ...rest } = n;
    return value === '' || value === null ? rest : { ...rest, [key]: value };
  });
}

/** The names of an interface setting: spaces, commas or semicolons, as the server reads it. */
export const interfaceNames = (value: unknown) => String(value ?? '').split(/[\s,;]+/).filter(Boolean);

export const toggleName = (names: string[], name: string) => (names.includes(name) ? names.filter(n => n !== name) : [...names, name]);

/** The interfaces the search shows; a chosen one the server does not have stays listed, so it can be unticked. */
export function matchInterfaces<T extends { name: string; up: boolean; addresses: string[] }>(found: T[], chosen: string[], q: string) {
  const all = [...found, ...chosen.filter(n => !found.some(i => i.name === n)).map(name => ({ name, up: false, addresses: [] as string[] }))];
  const want = q.trim().toLowerCase();
  return want ? all.filter(i => `${i.name} ${i.addresses.join(' ')}`.toLowerCase().includes(want)) : all;
}
