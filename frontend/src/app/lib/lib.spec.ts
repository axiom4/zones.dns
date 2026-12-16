// Tests of the pure helpers, run by Node itself (npm test): no browser and no test framework to install.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import nacl from 'tweetnacl';
import { interfaceNames, matchInterfaces, parseNetworks, setField, toggleName, writeNetworks } from './dhcp-networks.ts';
import { clampPage, matchRules, parseRules } from './custom-rules.ts';
import { errorText, fieldErrors } from './error-text.ts';
import { byMinute } from './activity.ts';
import { countryName, flag } from './geo-util.ts';
import { LoginError, seal } from './login-crypto.ts';
import { SPEC, TYPE_SPECS, compose, parse, tokenize, validate } from './record-types.ts';
import { cidrToZone, ptrToIp } from './reverse.ts';
import { blockLayer } from './proxy-reason.ts';

const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64');

test('cidrToZone: only whole octets, no host bits', () => {
  assert.equal(cidrToZone('10.0.0.0/24'), '0.0.10.in-addr.arpa');
  assert.equal(cidrToZone(' 192.168.0.0/16 '), '168.192.in-addr.arpa');
  assert.equal(cidrToZone('10.0.0.0/8'), '10.in-addr.arpa');
  for (const bad of ['10.0.0.1/24', '10.0.0.0/20', '300.0.0.0/8', 'fd00::/48', '']) assert.equal(cidrToZone(bad), null, bad);
});

test('ptrToIp: complete names of an IPv4 reverse zone', () => {
  assert.equal(ptrToIp('0.0.10.in-addr.arpa', '5'), '10.0.0.5');
  assert.equal(ptrToIp('168.192.in-addr.arpa', '7.1'), '192.168.1.7');
  assert.equal(ptrToIp('0.0.10.in-addr.arpa', '@'), null);
  assert.equal(ptrToIp('corp.lan', '5'), null);
});

test('flag and countryName: special codes', () => {
  assert.equal(flag('PRIV'), '🏠');
  assert.equal(flag('??'), '❔');
  assert.equal(flag('it'), '🇮🇹');
  assert.equal(countryName('PRIV'), 'Internal network');
  assert.equal(countryName('x'), 'Unknown');
  assert.equal(countryName('IT'), 'Italy');
});

test('seal: the server can read the packet and only the bound reply is accepted', () => {
  const server = nacl.box.keyPair();
  const { packet, open } = seal(nacl, b64(server.publicKey), { u: 'admin', p: 'secret' });
  const raw = Buffer.from(packet, 'base64');
  const plain = nacl.box.open(raw.subarray(56), raw.subarray(32, 56), raw.subarray(0, 32), server.secretKey);
  const body = JSON.parse(new TextDecoder().decode(plain!));
  assert.equal(body.u, 'admin');
  assert.ok(Math.abs(Date.now() - body.t) < 5000 && body.n.length >= 8);
  const reply = (fields: object) => {
    const nonce = nacl.randomBytes(24);
    const box = nacl.box(new TextEncoder().encode(JSON.stringify(fields)), nonce, raw.subarray(0, 32), server.secretKey);
    return b64(new Uint8Array([...nonce, ...box]));
  };
  const other = seal(nacl, b64(server.publicKey), {});
  assert.throws(() => other.open(reply({ token: 'x', n: body.n })), LoginError); // a reply for another request
  assert.deepEqual(open(reply({ token: 'x', n: body.n })), { token: 'x', n: body.n });
  assert.throws(() => open(reply({ token: 'x', n: body.n })), LoginError); // the key is wiped: a reply is read once
});

test('record types: RDATA parses into the form fields and composes back', () => {
  const cases: [string, string][] = [['A', '10.0.0.20'], ['MX', '10 mail.corp.lan.'], ['SRV', '0 5 5060 sip.corp.lan.'], ['CAA', '0 issue "letsencrypt.org"'],
    ['TXT', '"v=spf1 -all"']];
  for (const [type, value] of cases) {
    const fields = parse(SPEC[type], value);
    assert.ok(fields, `${type}: ${value}`);
    assert.deepEqual(tokenize(compose(SPEC[type], fields!)), tokenize(value), type);
  }
  assert.equal(parse(SPEC['MX'], 'mail.corp.lan.'), null); // the priority is missing: the raw editor is used
  assert.deepEqual(tokenize('"a \\"b\\" c" d'), [{ t: 'a "b" c', q: true }, { t: 'd', q: false }]);
  assert.equal(compose(SPEC['TXT'], { text: 'x'.repeat(300) }).split(' ').length, 2); // strings of 255 at most
  for (const spec of TYPE_SPECS) assert.equal(SPEC[spec.type], spec);
});

test('validate: numbers are plain digits', () => {
  const prio = SPEC['MX'].fields[0];
  assert.equal(validate(prio, '10'), '');
  for (const bad of ['1e3', '0x10', '1.0', '-1', '70000']) assert.notEqual(validate(prio, bad), '', bad);
});

test('errorText: only the strings of the error body', () => {
  assert.equal(errorText({ error: { name: ['Taken.'], ip: ['Bad.'] } }), 'Taken. Bad.');
  assert.equal(errorText({ error: { detail: 'Second factor required.', mfa_required: true } }), 'Second factor required.');
  assert.equal(errorText({ error: '<html>502</html>', message: 'Http failure response: 502' }), 'Http failure response: 502');
  assert.equal(errorText({ error: { isTrusted: true }, message: 'Http failure response: 0 Unknown Error' }), 'Http failure response: 0 Unknown Error'); // network error
  assert.equal(errorText({ message: 'Cancelled or timed out.' }), 'Cancelled or timed out.');
});

test('fieldErrors: one message per field, detail left out', () => {
  assert.deepEqual(fieldErrors({ error: { name: ['Taken.', 'Too long.'], detail: 'x', non_field_errors: ['y'] } }), { name: 'Taken. Too long.' });
  assert.deepEqual(fieldErrors({ error: ['a list'] }), {});
  assert.deepEqual(fieldErrors({}), {});
});

test('byMinute: 60 slots ending now, gaps are 0, blocked = DNS + proxy', () => {
  const now = Date.parse('2026-11-18T10:30:20Z');
  const [c, b] = byMinute([
    { t: '2026-11-18T10:30:00Z', count: 5, blocked: 1, proxy_blocked: 1 },
    { t: '2026-11-18T10:28:00Z', count: 3, blocked: 0, proxy_blocked: 0 },
    { t: '2026-11-18T09:00:00Z', count: 99, blocked: 9, proxy_blocked: 0 },  // older than the hour
  ], now);
  assert.equal(c.length, 60);
  assert.equal(c[59], 5); assert.equal(b[59], 2); assert.equal(c[57], 3); assert.equal(c[58], 0);
  assert.equal(c.reduce((a, x) => a + x, 0), 8);
});

test('validate: a missing value names its field, acronyms intact', () => {
  assert.equal(validate({ key: 'ip', label: 'IPv4 address', help: '' }, ''), 'Enter the IPv4 address.');
  assert.equal(validate({ key: 't', label: 'Text', help: '' }, ' '), 'Enter the text.');
  assert.equal(validate({ key: 'f', label: 'Flag', help: '', optional: true }, ''), '');
});

test('blockLayer: the layer of a proxy block, from the log reason', () => {
  assert.equal(blockLayer('blacklist: tracker.example (easylist)'), 'DNS blocklist: easylist');
  assert.equal(blockLayer('blacklist: ads.example (personal)'), 'DNS blocklist: Personal blocks');
  assert.equal(blockLayer('blacklist: x.ads.example (pattern ^(x|y)\\.)'), 'DNS blocklist: pattern ^(x|y)\\.');
  assert.equal(blockLayer('rule-list: ads.example (easyprivacy)'), 'Ad-block list: easyprivacy');
  assert.equal(blockLayer('ad-url: /pagead/'), 'Ad rule');
  assert.equal(blockLayer('popup-url: /popunder.js'), 'Popup rule');
  assert.equal(blockLayer('custom-rule: /banner-x/'), 'Your rule');
  for (const none of ['', 'Internal error: boom', 'DNS lookup failed']) assert.equal(blockLayer(none), '', none);
});

test('DHCP networks: the form edits the JSON setting without losing keys', () => {
  assert.deepEqual(parseNetworks(''), []);
  for (const bad of ['nope', '{}', '[1]', '[[]]']) assert.equal(parseNetworks(bad), null, bad);
  const list = parseNetworks('[{"network": "10.1.0.0/24", "wpad_url": "http://x/", "router": "10.1.0.1"}]')!;
  assert.deepEqual(setField(list, 0, 'router', ''), [{ network: '10.1.0.0/24', wpad_url: 'http://x/' }]);
  assert.deepEqual(setField(list, 0, 'lease', 600)[0]['lease'], 600);
  assert.equal(writeNetworks([]), '');
});

test('DHCP interface multiselect: names, toggle and search', () => {
  assert.deepEqual(interfaceNames(' bridge0, virbr1;eth0 '), ['bridge0', 'virbr1', 'eth0']);
  assert.deepEqual(toggleName(toggleName(['bridge0'], 'virbr1'), 'bridge0'), ['virbr1']);
  const found = [{ name: 'bridge0', up: true, addresses: ['192.168.1.2/24'] }, { name: 'virbr1', up: true, addresses: [] }];
  assert.deepEqual(matchInterfaces(found, ['gone0'], '').map(i => i.name), ['bridge0', 'virbr1', 'gone0']);
  assert.deepEqual(matchInterfaces(found, [], '192.168.1').map(i => i.name), ['bridge0']);
  assert.deepEqual(matchInterfaces(found, [], 'VIR').map(i => i.name), ['virbr1']);
});

test('parseRules: @@ never filter, ## hide (empty site: every site), the rest block; blank lines go', () => {
  const r = parseRules('@@bank.example\n\n  ##.ad  \nsite.example##.box\n/ads/\r\n');
  assert.deepEqual(r.map(x => [x.kind, x.where, x.what]), [['Never filter', '', 'bank.example'], ['Hide', 'every site', '.ad'], ['Hide', 'site.example', '.box'], ['Block', '', '/ads/']]);
  assert.deepEqual(parseRules(''), []);
});

test('matchRules: kind, site or text, case ignored; an empty search keeps all', () => {
  const r = parseRules('@@bank.example\nsite.example##.Box\n/ads/');
  assert.equal(matchRules(r, '  ').length, 3);
  assert.deepEqual(matchRules(r, 'BOX').map(x => x.line), ['site.example##.Box']);
  assert.deepEqual(matchRules(r, 'never').map(x => x.line), ['@@bank.example']);
  assert.deepEqual(matchRules(r, 'site.example').map(x => x.line), ['site.example##.Box']);
  assert.equal(matchRules(r, 'zzz').length, 0);
});

test('clampPage: a page past the end falls back to the last; no rules is one empty page', () => {
  assert.deepEqual(clampPage(0, 0, 10), { page: 0, pages: 1, from: 0 });
  assert.deepEqual(clampPage(0, 10, 10), { page: 0, pages: 1, from: 0 });
  assert.deepEqual(clampPage(1, 11, 10), { page: 1, pages: 2, from: 10 });
  assert.deepEqual(clampPage(5, 11, 10), { page: 1, pages: 2, from: 10 });
  assert.deepEqual(clampPage(-1, 25, 10), { page: 0, pages: 3, from: 0 });
});
