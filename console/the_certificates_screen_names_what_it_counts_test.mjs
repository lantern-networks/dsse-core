import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// Found on the help walk (2026-12-14), in the operator's view of an installer-built deployment.
const source = readFileSync(new URL('./certs.js', import.meta.url), 'utf8');
const fn = (name) => {
  const start = source.indexOf('function ' + name);
  return source.slice(start, source.indexOf('\n}\n', start) + 3);
};

const organizationName = (session, operator) => {
  const context = vm.createContext({ idpSession: session, signedInAsOperator: () => operator });
  vm.runInContext('function bl(o){return o.en;}\n' + fn('pkiOrganizationName') + '\nglobalThis.__name = pkiOrganizationName;', context);
  return (item) => context.__name(item);
};

test('a named organization is shown by its name', () => {
  const name = organizationName({ tenant_id: 'tenant_default' }, true);
  assert.equal(name({ tenant_id: 'tenant_x', tenant_display_name: 'Sample Trading' }), 'Sample Trading');
});

test("the operator's own unnamed organization reads as their own, never as its id", () => {
  const name = organizationName({ tenant_id: 'tenant_default' }, true);
  assert.equal(name({ tenant_id: 'tenant_default', tenant_display_name: 'tenant_default' }), 'Your organization');
});

test('another unnamed organization is not shown by its id', () => {
  const name = organizationName({ tenant_id: 'tenant_default' }, true);
  assert.equal(name({ tenant_id: 'tenant_other', tenant_display_name: 'tenant_other' }), 'Unnamed tenant');
  const customer = organizationName({ tenant_id: 'tenant_other' }, false);
  assert.equal(customer({ tenant_id: 'tenant_other', tenant_display_name: 'tenant_other' }), 'Unnamed tenant');
});

test('the trust share is shown only when machines were counted', () => {
  const at = source.indexOf('% trusted", ja: r.ready_pct');
  const guard = source.lastIndexOf('if (counted > 0) {', at);
  assert.ok(guard > 0 && at - guard < 300, 'the percentage badge must sit inside the counted-machines guard');
  assert.match(source, /const counted = \(r\.ready \|\| \[\]\)\.length \+ \(r\.not_ready \|\| \[\]\)\.length \+ \(r\.silent \|\| \[\]\)\.length;/);
});

test('the tenant row on a card is named, not printed from the id', () => {
  assert.match(source, /fields\.push\(\[bl\(\{ en: "Tenant", ja: "[^"]+" \}\), pkiOrganizationName\(item\)\]\);/);
});
