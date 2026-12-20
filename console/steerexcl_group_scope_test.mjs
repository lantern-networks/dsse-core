import {readFileSync} from 'node:fs';
import {webcrypto} from 'node:crypto';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// A device-group scope is chosen from the organization's device groups by name, never typed; an exclusion whose
// group is gone is marked in the list as applying to no device.
const source = readFileSync(new URL('./steerexcl.js', import.meta.url), 'utf8');
const ok = body => ({ok: true, status: 200, body});
const tick = () => new Promise(r => setImmediate(r));
const registry = names => ok({schema_version: 'admin_device_group_registry.v1', tenant_id: 'own',
  groups: names.map((name, i) => ({id: 'grp_' + i, tenant_id: 'own', name, device_count: 0}))});

function fixture(groups, lang = 'en') {
  const nodes = [], requests = [], fields = {};
  const el = (tag, props = {}, children = []) => {
    const n = {tag, style: {}, ...props, children: [], isConnected: true, handlers: {},
      appendChild(x) { if (x) this.children.push(x); }, remove() { this.isConnected = false; }, setAttribute(k, v) { this[k] = v; },
      addEventListener(k, v) { this.handlers[k] = v; }, querySelectorAll() { return []; }};
    Object.defineProperty(n, 'innerHTML', {set() { this.children = []; }});
    for (const c of Array.isArray(children) ? children : [children]) if (c) n.children.push(c);
    nodes.push(n);
    return n;
  };
  const uiField = spec => {
    const input = el(spec.type === 'select' ? 'select' : 'input', {value: spec.value ?? ''});
    const wrap = el('div', {class: 'ui-field', name: spec.name}, [input]);
    wrap.querySelector = () => input;
    return fields[spec.name] = {el: wrap, input, get: () => input.value.trim(), set: v => { input.value = v; }, setError: m => { wrap.error = m; }};
  };
  const c = vm.createContext({
    el, uiField, crypto: webcrypto, bl: x => x[lang], operateTenant: '', uiToast: () => {},
    uiBadge: (text, kind) => el('span', {text, kind}),
    uiState: (n, state, message, action) => { n.innerHTML = ''; n.appendChild(el('div', {state, text: message, action})); },
    freshRender: () => () => true,
    document: {body: el('body'), addEventListener() {}, removeEventListener() {}},
    MutationObserver: class { observe() {} disconnect() {} },
    apiFetch: async (m, p, b, plane) => {
      requests.push({m, p, b, plane});
      if (p === '/admin/tenant') return ok({tenant_id: 'own'});
      if (p.startsWith('/admin/device-groups')) return groups();
      if (m === 'POST') return c.postResponse ? c.postResponse(b) : ok({...b, status: 'active'});
      return ok({});
    },
  });
  vm.runInContext(source, c);
  c.renderSteerExclAuthored = () => {};
  const text = n => [n.text || '', n.textContent || '', ...(n.children || []).map(text)].join(' ');
  return {c, nodes, requests, fields, text,
    groupSelect: () => nodes.filter(n => n.tag === 'select' && n.class === 'ui-select').at(-1),
    groupField: () => nodes.find(n => n.tag === 'label' && (n.text === 'Device group' || n.text === '端末グループ') && n.class === 'ui-field-label'),
    submit: label => nodes.find(n => n.text === label).handlers.click(),
    posts: () => requests.filter(r => r.m === 'POST')};
}
async function openAsGroup(f, existing) {
  f.c.openSteerExclForm(f.c.document.body, existing);
  if (!existing) { f.fields.scope_type.input.value = 'device_group'; f.fields.scope_type.input.handlers.change(); }
  await tick();
  f.fields.ids.input.value = 'com.example.app';
}
const groupHost = f => f.nodes.find(n => n.tag === 'div' && n.class === 'ui-field' && n.children[0] === f.groupField());

test('a group scope is a select of the registry names, read from the control plane, and saves the chosen name', async () => {
  const f = fixture(() => registry(['Finance', 'QA']));
  await openAsGroup(f);
  const read = f.requests.find(r => r.p.startsWith('/admin/device-groups'));
  assert.equal(read.plane, 'control');
  assert.equal(f.fields.scope_id.el.style.display, 'none', 'no free-text id for a group scope');
  const select = f.groupSelect();
  assert.deepEqual(select.children.map(o => o.text), ['Choose a device group', 'Finance', 'QA']);
  assert.deepEqual(select.children.map(o => o.value), ['', 'Finance', 'QA']);
  assert.equal(select.value, '', 'nothing is chosen for the administrator');
  await f.submit('Add exclusion');
  assert.equal(f.posts().length, 0, 'no group chosen, nothing sent');
  assert.match(f.text(groupHost(f)), /Choose a device group\./);
  select.value = 'QA';
  await f.submit('Add exclusion');
  assert.equal(f.posts().length, 1);
  assert.equal(f.posts()[0].b.scope_type, 'device_group');
  assert.equal(f.posts()[0].b.scope_id, 'QA');
});

for (const [name, response] of Object.entries({
  'HTTP failure': () => ({ok: false, status: 503}),
  'unverified body': () => ok({groups: []}),
  'another organization': () => ok({schema_version: 'admin_device_group_registry.v1', tenant_id: 'other', groups: [{id: 'g', name: 'Finance'}]}),
})) test(`an unreadable registry (${name}) says so, offers no select and no free text, and saves nothing`, async () => {
  let current = response;
  const f = fixture(() => current());
  f.c.operateTenant = name === 'another organization' ? 'own' : '';
  await openAsGroup(f);
  assert.equal(f.groupSelect(), undefined);
  assert.equal(f.fields.scope_id.el.style.display, 'none');
  const state = f.nodes.find(n => n.state === 'error');
  assert.equal(state.text, 'Could not load device groups.');
  await f.submit('Add exclusion');
  assert.equal(f.posts().length, 0);
  assert.match(f.text(groupHost(f)), /The device groups are not loaded, so nothing was saved\./);
  current = () => registry(['Finance']);
  await state.action.onClick();
  assert.deepEqual(f.groupSelect().children.map(o => o.value), ['', 'Finance']);
});

test('no groups: says there are none and where to make one, and saves nothing', async () => {
  const f = fixture(() => registry([]));
  await openAsGroup(f);
  assert.equal(f.groupSelect(), undefined);
  assert.match(f.text(groupHost(f)), /There are no device groups yet\. Create one in the Device groups tab of the Devices screen\./);
  await f.submit('Add exclusion');
  assert.equal(f.posts().length, 0);
});

test('editing a rule whose group is gone does not keep the old name and says it was not found', async () => {
  const f = fixture(() => registry(['Finance']));
  await openAsGroup(f, {id: 'sx_old', tenant_id: 'own', scope_type: 'device_group', scope_id: 'Gone', excluded_app_signing_ids: ['com.example.app'], note: ''});
  assert.equal(f.groupSelect().value, '');
  assert.match(f.text(groupHost(f)), /The device group "Gone" of this exclusion was not found/);
  // A rename now carries the exclusion with it, so the Japanese screen does not offer that as a cause.
  const ja = fixture(() => registry(['Finance']), 'ja');
  await openAsGroup(ja, {id: 'sx_old', tenant_id: 'own', scope_type: 'device_group', scope_id: 'Gone', excluded_app_signing_ids: ['com.example.app'], note: ''});
  assert.match(ja.text(groupHost(ja)), /適用先の端末グループ「Gone」は見つかりませんでした。グループを選び直してください。/);
  assert.doesNotMatch(ja.text(groupHost(ja)), /名前が変わった/);
  const kept = fixture(() => registry(['Finance']));
  await openAsGroup(kept, {id: 'sx_old', tenant_id: 'own', scope_type: 'device_group', scope_id: 'Finance', excluded_app_signing_ids: ['com.example.app'], note: ''});
  assert.equal(kept.groupSelect().value, 'Finance');
  assert.doesNotMatch(kept.text(groupHost(kept)), /not found/);
});

test('a server refusal for a group that went away is not reported as possibly saved, and the groups are read again', async () => {
  const f = fixture(() => registry(['Finance']));
  f.c.postResponse = () => ({ok: false, status: 400, body: {reason: 'device_group_not_found'}});
  await openAsGroup(f);
  f.groupSelect().value = 'Finance';
  await f.submit('Add exclusion');
  await tick();
  assert.equal(f.requests.filter(r => r.p.startsWith('/admin/device-groups')).length, 2);
  assert.match(f.text(groupHost(f)), /This device group was not found, so nothing was saved\./);
  assert.doesNotMatch(f.text(f.c.document.body), /may already be saved/);
});

// The list: a group-scoped rule whose group is not in the registry is marked; unread is not "found" or "missing".
const policy = (id, scope_id) => ({id, tenant_id: 'own', scope_type: 'device_group', scope_id, excluded_app_signing_ids: ['com.example.app'], note: id, status: 'active'});
const feed = () => ok({schema_version: 'admin_steer_exclusions.v1', tenant_id: 'own', steer_exclusions: [policy('kept-rule', 'Finance'), policy('gone-rule', 'Gone')]});
function listFixture(groups) {
  const f = fixture(groups), normal = f.c.apiFetch;
  f.c.apiFetch = (m, p, b, plane) => {
    if (p.startsWith('/admin/steer-exclusions/observed')) return ok({tenant_id: 'own', total_estimate: 0, next_cursor: '', observed: []});
    if (p.startsWith('/admin/steer-exclusions')) return feed();
    return normal(m, p, b, plane);
  };
  return f;
}
const rowText = (f, host, note) => f.text(host.children[0].children[1].children.find(r => f.text(r).includes(note)));

test('the list marks a group-scoped rule whose group was not found as applying to no device', async () => {
  const f = listFixture(() => registry(['Finance'])), host = f.c.el('div');
  await f.c.renderSteerExclList(host);
  assert.equal(f.requests.find(r => r.p.startsWith('/admin/device-groups')).plane, 'control');
  assert.match(rowText(f, host, 'gone-rule'), /Group not found.*Applies to no device\./);
  assert.doesNotMatch(rowText(f, host, 'kept-rule'), /Group not found/);
});

test('when the registry cannot be read the list marks nothing and says the groups were not checked', async () => {
  const f = listFixture(() => ({ok: false, status: 503})), host = f.c.el('div');
  await f.c.renderSteerExclList(host);
  assert.doesNotMatch(f.text(host), /Group not found/);
  assert.match(f.text(host), /Device groups could not be loaded, so whether each group still exists was not checked\./);
});
