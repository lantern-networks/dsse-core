// Tenants shows, for each tenant, the devices it has enrolled and its seats as "in use / given" (0.5.2). Both come
// from Licensing & Seats (GET /admin/license): a connector holds a seat and is not a device, a tenant that list does
// not name has none of either, and a list that cannot be read is said as "—", not as 0.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

const read = (f) => readFileSync(new URL('./' + f, import.meta.url), 'utf8');
function node(tag, props = {}, children = []) {
  const n = {tag, ...props, style: {}, children: [], listeners: {}, classList: {remove() {}, add() {}},
    appendChild(c) { if (c) this.children.push(c); return c; },
    addEventListener(k, f) { (this.listeners[k] = this.listeners[k] || []).push(f); },
    querySelectorAll(sel) { return all(this).filter((x) => x !== this && matches(x, sel)); },
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }};
  Object.defineProperty(n, 'innerHTML', {get() { return ''; }, set() { n.children.length = 0; }});
  for (const c of [].concat(children)) if (c) n.children.push(c);
  return n;
}
function matches(n, sel) {
  const attr = sel.match(/^\[([\w-]+)="(.*)"\]$/);
  return !!attr && n[attr[1]] === attr[2];
}
function all(n) { return [n].concat((n.children || []).flatMap(all)); }
const text = (n) => all(n).map((x) => x.text || '').join(' ').replace(/\s+/g, ' ').trim();
const tenants = [
  {tenant_id: 't_a', display_name: 'Acme', status: 'active', operator_managed: true},
  {tenant_id: 't_b', display_name: 'Beta', status: 'active', operator_managed: true},
  {tenant_id: 't_c', display_name: 'Gamma', status: 'active'},
];

async function list(lang, license) {
  const asked = [];
  const c = vm.createContext({el: node, bl: (x) => x[lang], document: {createTextNode: (t) => node('#text', {text: t})},
    uiState() {}, freshRender: () => () => true, uiBadge: (t, kind) => node('badge', {text: t, kind}),
    organizationSetupMerged: async () => null, organizationSetupBadge: () => node('badge', {text: 'setup'}), openOrgSetup() {},
    apiFetch: async (method, path) => {
      asked.push(method + ' ' + path);
      if (path === '/admin/tenants') return {ok: true, body: {tenants}};
      if (path === '/admin/license') return license;
      return {ok: false, status: 500};
    }});
  vm.runInContext(read('organizations.js'), c);
  const host = node('div');
  await c.renderOrgList(host);
  for (let i = 0; i < 3; i++) await new Promise((r) => setImmediate(r));
  const heads = all(host).filter((x) => x.tag === 'th').map((x) => x.text);
  const cells = (id) => [text(host.querySelector('[data-devices-for="' + id + '"]')), text(host.querySelector('[data-seats-for="' + id + '"]'))];
  return {heads, cells, asked, host};
}

const license = {ok: true, status: 200, body: {tenants: [
  {tenant_id: 't_a', allocated: 10, used: 4, connectors: 1},
  {tenant_id: 't_b', allocated: 2, used: 3, connectors: 0},
]}};

test('each tenant shows its devices (connectors left out) and its seats in use / given', async () => {
  const s = await list('en', license);
  assert.deepEqual(s.heads.slice(5, 7), ['Devices', 'Seats (in use / given)']);
  assert.deepEqual(s.cells('t_a'), ['3', '4 / 10']);
  assert.deepEqual(s.cells('t_c'), ['0', '0 / none'], 'a tenant Licensing & Seats does not name has neither');
  assert.equal(s.asked.filter((x) => x === 'GET /admin/license').length, 1, 'read once for the whole list');
});

test('a tenant using more seats than it was given is marked, in Japanese too', async () => {
  const s = await list('ja', license);
  assert.deepEqual(s.heads.slice(5, 7), ['端末', 'シート（使用中／割り当て）']);
  assert.deepEqual(s.cells('t_b'), ['3', '3 / 2 超過']);
  const over = all(s.host.querySelector('[data-seats-for="t_b"]')).find((x) => x.tag === 'badge');
  assert.equal(over.kind, 'warn');
  assert.deepEqual(s.cells('t_c'), ['0', '0 / なし']);
  assert.ok(!all(s.host.querySelector('[data-seats-for="t_a"]')).some((x) => x.tag === 'badge'), 'within its seats: no mark');
});

test('seats that cannot be read are a dash, not zero, and the list is still drawn', async () => {
  for (const failed of [{ok: false, status: 503, body: {error: 'standby'}}, {ok: true, status: 200, body: {}}]) {
    const s = await list('ja', failed);
    for (const id of ['t_a', 't_b', 't_c']) assert.deepEqual(s.cells(id), ['—', '—']);
    assert.ok(text(s.host).includes('Acme'));
  }
});
