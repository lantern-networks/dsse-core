// A network's subnets are changed in place (0.5.2). The Networks screen offered only Delete, and deleting a network a
// site uses leaves the site with a network that reaches nothing; adding it again gave it a new id. Edit sends the
// change to the same network (PUT, same id and organization), and confirms it by reading the list back.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('./networkzones.js', import.meta.url), 'utf8');

function node(tag, props = {}, children = []) {
  const n = { tag, props, ...props, style: {}, children: [], listeners: {}, isConnected: true,
    appendChild(c) { if (c != null) this.children.push(c); return c; },
    addEventListener(type, fn) { this.listeners[type] = fn; }, setAttribute() {} };
  for (const c of [children].flat(Infinity)) if (c != null) n.appendChild(c);
  return n;
}
const all = (n) => (Array.isArray(n) ? n.flatMap(all) : n && typeof n === 'object' ? [n, ...(n.children || []).flatMap(all)] : []);

function screen({ whole = false, rows, answer, lang = 'en' }) {
  const calls = [], fields = {}, toasts = [];
  let listed = rows.map((r) => ({ ...r }));
  let modal = null, submit = null;
  const c = vm.createContext({
    idpSession: { permissions: ['admin.vlan.write'], tenant_id: 'tenant_op' },
    operateTenant: whole ? null : 'tenant_b', answeringForTheDeployment: () => whole,
    bl: (x) => x[lang] || x.en, baseForPlane: () => 'https://admin.example.test', localStorage: { getItem: () => '' },
    el: (tag, props, children) => { const n = node(tag, props, children); if (tag === 'button' && props && props.class === 'ui-btn ui-btn-primary') submit = n; return n; },
    uiField: (spec) => {
      const f = { spec, value: spec.value || '', error: '', el: node('div'), validate() { return true; }, get() { return f.value.trim(); }, setError(m) { f.error = m; }, focus() {} };
      fields[spec.name] = f; return f;
    },
    uiModal: (spec) => { modal = { spec, closed: false, close() { modal.closed = true; } }; return modal; },
    uiToast: (m) => toasts.push(m), uiState() {}, freshRender: () => () => true, emptyBox: () => node('div'),
    apiFetch: async (method, path, body) => {
      calls.push({ method, path, body });
      if (method === 'PUT') {
        if (answer) return answer;
        const q = new URL('https://x' + path).searchParams;
        const id = decodeURIComponent(path.split('/')[3].split('?')[0]);
        const owner = whole ? q.get('tenant_id') : 'tenant_b';
        const row = listed.find((r) => r.id === id && (r.tenant_id || '') === owner);
        row.name = body.name; row.cidrs = body.cidrs;
        return { ok: true, status: 200, body: { ...row } };
      }
      if (path === '/admin/vlan-objects') return { ok: true, status: 200, body: { objects: listed } };
      if (path === '/admin/tenants') return { ok: true, status: 200, body: { tenants: [] } };
      if (path === '/admin/sites') return { ok: true, status: 200, body: { sites: [] } };
      return { ok: true, status: 200, body: { networks: [] } };
    },
  });
  vm.runInContext(source, c);
  const render = c.renderZones;
  c.renderZones = async () => {};
  return { c, render, calls, fields, toasts, modal: () => modal, submit: () => submit, listed: () => listed };
}

test('Edit fills in the network and saves it in place, keeping its id, organization and class', async () => {
  const row = { id: 'net-1', name: 'Office', tenant_id: 'tenant_b', class: 'management', cidrs: ['10.1.0.0/24', '10.2.0.0/24'] };
  const s = screen({ rows: [row, { id: 'net-1', name: 'Shared', class: 'server', cidrs: ['10.9.0.0/24'] }] });
  s.c.openNetworkForm({ __renderSeq: 1 }, row);
  assert.equal(s.modal().spec.title, 'Edit network');
  assert.equal(s.fields.name.value, 'Office');
  assert.equal(s.fields.cidrs.value, '10.1.0.0/24, 10.2.0.0/24');
  assert.equal(s.submit().text, 'Save');
  s.fields.cidrs.value = '10.1.0.0/23, fd00::/64';
  await s.submit().listeners.click();
  const sent = s.calls.filter((x) => x.method !== 'GET');
  assert.deepEqual(sent.map((x) => x.method + ' ' + x.path), ['PUT /admin/vlan-objects/net-1'], 'one change to the same network, and no new one');
  assert.deepEqual(JSON.parse(JSON.stringify(sent[0].body)), { name: 'Office', cidrs: ['10.1.0.0/23', 'fd00::/64'] });
  assert.ok(s.modal().closed, 'the confirmed change closes the dialog');
  assert.deepEqual(s.toasts, ['Network saved.']);
  assert.equal(s.listed()[0].class, 'management');
});

test('from the whole deployment, Edit names whose network it is', async () => {
  for (const [row, want] of [[{ id: 'office', name: 'Office', tenant_id: 'tenant_op', class: 'server', cidrs: ['10.1.0.0/24'] }, 'tenant_op'],
    [{ id: 'office', name: 'Office', class: 'server', cidrs: ['10.9.0.0/24'] }, '']]) {
    const s = screen({ whole: true, rows: [row, { id: 'office', name: 'Office', tenant_id: 'tenant_b', class: 'server', cidrs: ['10.2.0.0/24'] }] });
    s.c.openNetworkForm({ __renderSeq: 1 }, row);
    s.fields.cidrs.value = '10.7.0.0/24';
    await s.submit().listeners.click();
    const put = s.calls.find((x) => x.method === 'PUT');
    assert.equal(new URL('https://x' + put.path).searchParams.get('tenant_id'), want);
    assert.deepEqual(s.toasts, ['Network saved.'], 'confirmed by organization and id although another organization has the same id');
    assert.deepEqual(s.listed().find((r) => r.tenant_id === 'tenant_b').cidrs, ['10.2.0.0/24']);
  }
});

test('a refused change says why, marks the subnets, and can be sent again', async () => {
  const row = { id: 'net-1', name: 'Office', tenant_id: 'tenant_b', class: 'server', cidrs: ['10.1.0.0/24'] };
  const s = screen({ lang: 'ja', rows: [row], answer: { ok: false, status: 400, body: { error: '"10.1.0.0" is not a subnet', code: 'invalid_subnet', value: '10.1.0.0' } } });
  s.c.openNetworkForm({ __renderSeq: 1 }, row);
  assert.equal(s.modal().spec.title, 'ネットワークを編集');
  await s.submit().listeners.click();
  assert.match(s.fields.cidrs.error, /サブネットとして読めないものがあります：10\.1\.0\.0。/);
  assert.equal(s.submit().disabled, false);
  assert.equal(s.modal().closed, false);
  await s.submit().listeners.click();
  assert.equal(s.calls.filter((x) => x.method === 'PUT').length, 2, 'the refused change could be sent again');
});

test('Edit is offered where Delete is, and Add still adds a new network', async () => {
  const rows = [{ id: 'office', name: 'Office', tenant_id: 'tenant_b', class: 'server', cidrs: ['10.2.0.0/24'] },
    { id: 'office', name: 'Office', tenant_id: 'tenant_op', class: 'server', cidrs: ['10.1.0.0/24'] },
    { id: 'office', name: 'Office', class: 'server', cidrs: ['10.9.0.0/24'] }];
  const s = screen({ whole: true, rows });
  const section = node('section');
  await s.render(section);
  const buttons = all(section).filter((n) => n.tag === 'button').map((n) => n.text);
  assert.equal(buttons.filter((t) => t === 'Edit').length, 2, 'not for the customer\'s row, which is changed with the customer entered');
  assert.equal(buttons.filter((t) => t === 'Delete').length, 2);
  const add = screen({ rows: [] });
  add.c.openNetworkForm({ __renderSeq: 1 });
  assert.equal(add.modal().spec.title, 'Add a network');
  assert.equal(add.fields.name.value, '');
});
