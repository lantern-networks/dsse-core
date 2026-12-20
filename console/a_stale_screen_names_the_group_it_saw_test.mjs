import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// Review R3-3 and R3-4 (2026-12-18). An incoming-exception editor opened from a list read before a rename sent the
// id of the newer group that took the old name; an old group called "*" was offered as a destination; and the
// enrolment-token form sent only the group's name, so a form opened before a rename issued a token for a name no
// group had. The screens now send what the server needs to tell these apart.

function node(tag, props = {}, children = []) {
  const n = {tag, ...props, children: [], listeners: {},
    appendChild(child) { if (child) this.children.push(child); return child; },
    addEventListener(event, fn) { this.listeners[event] = fn; }};
  for (const child of [children].flat(Infinity)) if (child) n.children.push(child);
  return n;
}

function load(file, extra) {
  const fields = {}, sent = [], made = [];
  const c = vm.createContext({
    bl: v => v.en, el: (...a) => { const n = node(...a); made.push(n); return n; }, uiBadge: text => node('span', {text}),
    uiState: () => {}, freshRender: () => () => true, window: {dsseFormatTime: v => String(v)},
    uiToast: () => {}, uiModal: opts => ({...opts, close() { this.closed = true; }}),
    uiField: spec => { const f = {spec, el: node('div', {querySelector: () => ({setAttribute() {}})}), value: spec.value || '',
      get() { return this.value; }, validate: () => true, focus() {}, setError(e) { this.error = e; }}; fields[spec.name] = f; return f; },
    ...extra(sent),
  });
  vm.runInContext(readFileSync(new URL(file, import.meta.url), 'utf8'), c);
  // The list redraws after a save; it is not what these tests look at.
  c.renderIncomingView = () => {};
  c.renderEnrolmentTokensView = () => {};
  return {c, fields, sent, made};
}
const button = (made, text) => made.find(n => n.tag === 'button' && n.text === text);

const groups = {ok: true, status: 200, body: {groups: [{id: 'dg-new', name: 'Finance'}, {id: 'dg-star', name: '*'}, {id: 'dg-acc', name: 'Accounting'}]}};

test('an exception saved from the list says which group it was listed on, and names the group by id', async () => {
  const {c, fields, sent, made} = load('./incoming.js', sent => ({
    catalogIndex: async () => ({endpoints: [{alias: 'jump', address: '10.0.9.9'}], services: []}),
    apiFetch: async (method, path, body) => {
      if (path === '/admin/device-groups') return groups;
      sent.push({method, path, body});
      return {ok: true, status: 200, body: {}};
    },
  }));
  // The row came from a list read before Finance was renamed: it still says Finance.
  const listed = {id: 'in_allow', source_server: '10.0.9.9', device_group: 'Finance', mode: 'allow', protocol: 'tcp', port: 3389,
    business_owner: 'facilities', expires_at: '2027-01-01T00:00:00Z', status: 'active', max_session_seconds: 0, approval_required: false};
  await c.openExceptionForm({}, listed);
  assert.ok(!fields.grp.spec.options.some(o => o.value === '*'), 'an old group called "*" is not offered as a destination');
  await button(made, 'Save').listeners.click();
  const saved = sent.find(s => s.path === '/admin/legacy-exceptions');
  assert.equal(saved.body.device_group, 'Finance');
  assert.equal(saved.body.device_group_id, 'dg-new');
  assert.equal(saved.body.previous_device_group, 'Finance', 'the server is told where the exception was listed');
});

test('a new exception says nothing about a previous group', async () => {
  const {c, fields, sent, made} = load('./incoming.js', sent => ({
    catalogIndex: async () => ({endpoints: [{alias: 'jump', address: '10.0.9.9'}], services: []}),
    apiFetch: async (method, path, body) => {
      if (path === '/admin/device-groups') return groups;
      sent.push({method, path, body});
      return {ok: true, status: 200, body: {}};
    },
  }));
  await c.openExceptionForm({});
  fields.id.value = 'in_new'; fields.src.value = '10.0.9.9'; fields.grp.value = 'Accounting';
  await button(made, 'Add exception').listeners.click();
  const saved = sent.find(s => s.path === '/admin/legacy-exceptions');
  assert.equal(saved.body.device_group_id, 'dg-acc');
  assert.ok(!Object.hasOwn(saved.body, 'previous_device_group'));
});

test('the token form names the group by id, never offers "*", and reads a refused group as a changed form', async () => {
  const {c, fields, sent, made} = load('./enrolmenttokens.js', sent => ({
    apiFetch: async (method, path, body) => {
      if (path === '/admin/device-groups') return groups;
      sent.push({method, path, body});
      return {ok: false, status: 409, body: {code: 'device_group_changed', error: 'the device group changed after this form was opened'}};
    },
  }));
  await c.openEnrolTokenForm({});
  assert.deepEqual([...fields.group.spec.options.map(o => o.value)], ['', 'Finance', 'Accounting']);
  fields.label.value = 'kit'; fields.group.value = 'Finance';
  await button(made, 'Approve device').listeners.click();
  const issued = sent.find(s => s.path === '/admin/enrolment-tokens');
  assert.equal(issued.body.group, 'Finance');
  assert.equal(issued.body.group_id, 'dg-new');
  assert.match(c.enrolTokenRefusalText({status: 409, body: {code: 'device_group_changed', error: 'x'}}), /no longer exists or has been renamed/);
  assert.equal(fields.group.error, c.enrolTokenRefusalText({status: 409, body: {code: 'device_group_changed'}}), 'the refusal is shown under the group');
  for (const code of ['device_group_unknown', 'device_group_reserved']) {
    assert.match(c.enrolTokenRefusalText({status: 409, body: {code, error: 'x'}}), /No device group has this name/);
  }
});
