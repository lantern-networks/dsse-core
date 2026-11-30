import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

const source = readFileSync(new URL('./fleetstatus.js', import.meta.url), 'utf8');

function fixture() {
  function el(tag, attrs = {}, children = []) {
    const node = { tag, ...attrs, children: [], appendChild(child) {
      if (child) this.children.push(child);
      return child;
    } };
    Object.defineProperty(node, 'textContent', {
      get() { return String(this.text ?? '') + this.children.map(child => child.textContent ?? child.text ?? '').join(''); },
      set(value) { node.text = value; node.children = []; },
    });
    Object.defineProperty(node, 'innerHTML', { set(value) { assert.equal(value, ''); node.children = []; } });
    for (const child of Array.isArray(children) ? children : [children]) node.appendChild(child);
    return node;
  }
  const c = vm.createContext({
    el, bl: text => text.en, ovEmpty: text => el('div', { text }),
    uiBadge: (text, tone) => el('span', { text, tone }),
    document: { createTextNode: text => ({ textContent: text }) },
  });
  vm.runInContext(source, c);
  return { c, el };
}

const fleet = formed => ({ ok: true, status: 200, body: {
  fleet_view_formed: formed, in_sync: formed,
  edges: [{ region_id: 'region-a', status: 'current', rule_count: 3 }],
} });

test('forming fleet does not claim every Edge or a green complete view', async () => {
  const { c, el } = fixture(), host = el('div');
  let more = '';
  await c.ovLoadFleetConfig(host, value => { more = value; }, Promise.resolve(fleet(false)));
  assert.match(more, /forming|not yet complete/i);
  assert.doesNotMatch(more, /all 1 in effect|0 of 1 behind/i);
  assert.match(host.textContent, /forming|not yet complete/i);
  const chip = c.fleetStripChip(fleet(false));
  assert.match(chip.textContent, /forming|not yet complete/i);
  assert.ok(chip.children.some(child => /ov-dot-warn/.test(child.class ?? '')));
});

test('formed fleet still reports all current Edges normally', async () => {
  const { c, el } = fixture(), host = el('div');
  let more = '';
  await c.ovLoadFleetConfig(host, value => { more = value; }, Promise.resolve(fleet(true)));
  assert.equal(more, 'all 1 in effect');
  const chip = c.fleetStripChip(fleet(true));
  assert.ok(chip.children.some(child => /ov-dot-ok/.test(child.class ?? '')));
});

test('fleet grouping handles region and status names that are JavaScript object keys', () => {
  const { c } = fixture();
  const rows = [
    { region_id: '__proto__', status: 'current', rule_count: 1 },
    { region_id: 'constructor', status: 'constructor', rule_count: 1 },
  ];
  const rollup = c.fleetRollup({ edges: rows });
  assert.equal(rollup.regions.length, 2);
  assert.equal(rollup.regions.reduce((count, region) => count + region.all.length, 0), 2);
  assert.equal(c.fleetByState(rows).length, 2);
});

// B4 (2026-11-21): the deployment renews its certificates by itself, so an Edge whose renewal has not arrived is
// named on the dashboard — in its region's list and on the strip — with the day the first such certificate ends.
test('an Edge whose certificate renewal is late is shown, and one on time is not', async () => {
  const { c, el } = fixture();
  const body = (overdue) => ({ ok: true, status: 200, body: { fleet_view_formed: true, in_sync: true, edges: [
    { region_id: 'region-a', status: 'current', rule_count: 3, certificate_ends_at: '2027-11-21T00:00:00Z', certificate_renewal_overdue: overdue },
    { region_id: 'region-a', status: 'current', rule_count: 3, certificate_ends_at: '2027-12-01T00:00:00Z' },
  ] } });
  const late = el('div');
  await c.ovLoadEdgesByRegion(late, () => {}, Promise.resolve(body(true)));
  assert.match(late.textContent, /Certificate not renewed: 1 Edge \(expires 2027-11-21\)/);
  const strip = c.fleetStripChip(body(true));
  assert.match(strip.textContent, /1 certificate not renewed/);
  assert.equal(strip.children[0].class, 'ov-dot ov-dot-warn');
  const onTime = el('div');
  await c.ovLoadEdgesByRegion(onTime, () => {}, Promise.resolve(body(false)));
  assert.doesNotMatch(onTime.textContent, /not renewed/);
  assert.doesNotMatch(c.fleetStripChip(body(false)).textContent, /not renewed/);
});
