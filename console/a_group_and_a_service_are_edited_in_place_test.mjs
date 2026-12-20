// A rule names a group or a service by its id. Changing one used to mean deleting it and adding it again, which
// gave it a new id: the rules that named the old one stopped matching, and a deny rule stopped denying. "Edit"
// saves under the same id, and the save counts only when the list read back holds that id with what was stored.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const GROUPS = '/admin/assets/groups';
const SERVICES = '/admin/assets/services';

function fixture({ groups = [], services = [], endpoints = [] } = {}) {
  const store = { [GROUPS]: structuredClone(groups), [SERVICES]: structuredClone(services) };
  const server = { applyWrites: true, unreachable: false, refuse: '', keepAs: '' };
  const posts = [], toasts = [], modals = [], fields = [];
  function el(tag, props = {}, children = []) {
    const node = { tag, ...props, style: {}, children: [], handlers: {}, disabled: false,
      appendChild(child) { if (child == null) return; if (typeof child === 'object') child.parent = this; this.children.push(child); },
      addEventListener(event, handler) { this.handlers[event] = handler; },
      setAttribute() {}, querySelector: () => el('select') };
    if (typeof props.onClick === 'function') node.handlers.click = props.onClick;
    Object.defineProperty(node, 'innerHTML', { set() { this.children = []; } });
    for (const child of [children].flat(Infinity)) node.appendChild(child);
    return node;
  }
  const uiField = (spec) => {
    const input = el(spec.type === 'select' ? 'select' : 'input', { type: spec.type });
    if (spec.type === 'checkbox') input.checked = !!spec.value; else input.value = spec.value == null ? '' : String(spec.value);
    const f = { spec, input, error: '', el: el('div', {}, [input]),
      get: () => (spec.type === 'checkbox' ? input.checked : String(input.value).trim()),
      validate: () => !spec.required || f.get() !== '', focus() {}, setError(msg) { f.error = msg; } };
    fields.push(f);
    return f;
  };
  // An administrator who may change the catalog: the buttons are offered only to such a reader.
  const context = vm.createContext({
    idpSession: { permissions: ['admin.endpoints.read', 'admin.endpoints.write'] },
    el, uiField, bl: (x) => x.en, uiState() {}, freshRender: () => () => true,
    uiBadge: (text) => el('span', { text }),
    uiToast: (message, kind) => toasts.push({ message, kind }),
    uiModal: (opts) => { const m = { ...opts, closed: false, close() { m.closed = true; } }; modals.push(m); return m; },
    uiConfirm: async () => true,
    document: { createTextNode: (text) => text },
    apiFetch: async (method, path, body) => {
      if (method === 'GET' && store[path]) return { ok: true, status: 200, body: structuredClone(store[path]) };
      if (method === 'GET' && path === '/admin/assets/endpoints') return { ok: true, status: 200, body: structuredClone(endpoints) };
      if (method === 'GET' && path === '/admin/catalog-groups') return { ok: true, status: 200, body: { groups: [] } };
      if (method === 'POST' && store[path]) {
        const sent = JSON.parse(JSON.stringify(body));
        posts.push({ path, body: sent });
        if (server.unreachable) throw new TypeError('Failed to fetch');
        if (server.refuse) return { ok: false, status: 400, body: { error: server.refuse } };
        // As the catalog does: an empty id is a new object under a new id; an existing id is replaced whole.
        const stored = { ...sent, id: sent.id || 'new-' + posts.length };
        if (server.keepAs) stored.alias = server.keepAs; // a name in use is kept with "-2" added
        if (server.applyWrites) {
          const list = store[path];
          const at = list.findIndex((x) => x.id === stored.id);
          if (at >= 0) list[at] = stored; else list.push(stored);
        }
        return { ok: true, status: 200, body: structuredClone(stored) };
      }
      throw new Error('unexpected ' + method + ' ' + path);
    },
  });
  vm.runInContext(readFileSync(new URL('./assets.js', import.meta.url), 'utf8'), context);
  const nodes = (n) => (Array.isArray(n) ? n.flatMap(nodes) : n && typeof n === 'object' ? [n, ...n.children.flatMap(nodes)] : []);
  const section = el('section');
  const row = (name) => nodes(section).find((n) => n.tag === 'tr' && nodes(n).some((c) => c.tag === 'strong' && c.text === name));
  const button = (host, text) => nodes(host).find((n) => n.tag === 'button' && n.text === text);
  const modal = () => modals.at(-1);
  const field = (name) => fields.filter((f) => f.spec.name === name).at(-1);
  const box = (label) => nodes(modal().body).find((n) => n.tag === 'span' && n.text === label).parent.children[0];
  const save = () => modal().footer.at(-1).handlers.click();
  return { context, store, server, posts, toasts, section, nodes, row, button, modal, field, box, save };
}

const financeServers = { id: 'grp-7', tenant_id: 't1', alias: 'Finance servers', tier0: true,
  static_members: ['ep-a', 'ep-gone'], dynamic: { platform: 'macos', steered: true } };
const endpoints = [{ id: 'ep-a', tenant_id: 't1', alias: 'A', kind: 'network' }, { id: 'ep-b', tenant_id: 't1', alias: 'B', kind: 'network' }];

async function openGroupEdit(f) {
  await f.context.renderGroupsSection(f.section);
  await f.button(f.row('Finance servers'), 'Edit').handlers.click();
  assert.equal(f.modal().title, 'Edit group');
}

test('an edited group is saved under its own id, with what the form does not show kept', async () => {
  const f = fixture({ groups: [financeServers], endpoints });
  await openGroupEdit(f);
  assert.equal(f.field('alias').get(), 'Finance servers');
  assert.equal(f.field('tier0').get(), true);
  assert.equal(f.field('plat').get(), 'macos');
  // A chosen member that is no longer in the catalog is still listed, so the edit does not drop it unseen.
  assert.equal(f.box('A').checked, true);
  assert.equal(f.box('B').checked, false);
  assert.equal(f.box('ep-gone (removed)').checked, true);

  f.field('alias').input.value = 'Finance hosts';
  f.box('B').checked = true;
  await f.save();

  assert.equal(f.posts.length, 1);
  assert.equal(f.posts[0].path, GROUPS);
  assert.deepEqual(f.posts[0].body, { id: 'grp-7', tenant_id: 't1', alias: 'Finance hosts', tier0: true,
    static_members: ['ep-a', 'ep-b', 'ep-gone'], dynamic: { platform: 'macos', steered: true } });
  assert.deepEqual(f.store[GROUPS].map((g) => [g.id, g.alias]), [['grp-7', 'Finance hosts']]);
  assert.deepEqual(f.toasts, [{ message: 'Saved.', kind: 'ok' }]);
  assert.equal(f.modal().closed, true);
});

test('clearing the members and the platform in an edit sends them cleared', async () => {
  const f = fixture({ groups: [financeServers], endpoints });
  await openGroupEdit(f);
  for (const label of ['A', 'ep-gone (removed)']) f.box(label).checked = false;
  f.field('plat').input.value = '';
  await f.save();
  assert.deepEqual(f.posts[0].body, { id: 'grp-7', tenant_id: 't1', alias: 'Finance servers', tier0: true, dynamic: { steered: true } });
  assert.equal(f.modal().closed, true);
});

test('an edited service is saved under its own id, and a built-in service offers neither edit nor delete', async () => {
  const f = fixture({ services: [
    { id: 'svc-3', tenant_id: 't1', alias: 'PostgreSQL', ports: [{ protocol: 'tcp', port: 5432 }] },
    { id: 'builtin-ssh', tenant_id: '', alias: 'SSH', ports: [{ protocol: 'tcp', port: 22 }], built_in: true },
  ] });
  await f.context.renderServicesSection(f.section);
  assert.equal(f.button(f.row('SSH'), 'Edit'), undefined);
  // Nor a Delete: the server holds no record of a shipped service, and deleting it answered "not found".
  assert.equal(f.button(f.row('SSH'), 'Delete'), undefined);
  assert.notEqual(f.button(f.row('PostgreSQL'), 'Delete'), undefined);
  await f.button(f.row('PostgreSQL'), 'Edit').handlers.click();
  assert.equal(f.modal().title, 'Edit service');
  assert.equal(f.field('alias').get(), 'PostgreSQL');
  const port = f.nodes(f.modal().body).find((n) => n.placeholder === 'port');
  assert.equal(port.value, '5432');
  port.value = '5433';
  port.handlers.input();
  await f.save();
  assert.deepEqual(f.posts.map((p) => [p.path, p.body]), [[SERVICES, { id: 'svc-3', tenant_id: 't1', alias: 'PostgreSQL', ports: [{ protocol: 'tcp', port: 5433 }] }]]);
  assert.deepEqual(f.store[SERVICES].map((s) => s.id), ['svc-3', 'builtin-ssh']);
  assert.deepEqual(f.toasts, [{ message: 'Saved.', kind: 'ok' }]);
  assert.equal(f.modal().closed, true);
});

test('an edit that is refused, unanswered or not read back is not reported as saved', async () => {
  const f = fixture({ groups: [financeServers], endpoints });
  await openGroupEdit(f);
  f.field('alias').input.value = 'Finance hosts';
  const submit = f.modal().footer.at(-1);

  f.server.refuse = 'alias is not allowed';
  await f.save();
  assert.deepEqual(f.toasts.at(-1), { message: 'alias is not allowed', kind: 'err' });
  assert.equal(f.field('alias').error, 'alias is not allowed');

  f.server.refuse = '';
  f.server.unreachable = true;
  await f.save();
  assert.equal(f.toasts.at(-1).kind, 'err');
  assert.match(f.toasts.at(-1).message, /could not be confirmed/);

  f.server.unreachable = false;
  f.server.applyWrites = false; // answered 200, and the list still holds the old group
  await f.save();
  assert.match(f.toasts.at(-1).message, /could not be confirmed/);
  assert.equal(f.modal().closed, false);
  assert.equal(submit.disabled, false);

  f.server.applyWrites = true;
  await f.save();
  assert.deepEqual(f.toasts.at(-1), { message: 'Saved.', kind: 'ok' });
  assert.equal(f.modal().closed, true);
  assert.deepEqual(f.posts.map((p) => p.body.id), ['grp-7', 'grp-7', 'grp-7', 'grp-7']);
  assert.deepEqual(f.store[GROUPS].map((g) => [g.id, g.alias]), [['grp-7', 'Finance hosts']]);
});

// ★ A NAME IN USE IS KEPT WITH "-2" ADDED, AND THE READER IS TOLD (0.5.2 walk, 2026-12-11). Servers, groups and
// services share their names; a group renamed to one in use was saved as "<name>-2" while the screen said "Saved."
test('a save kept under another name says the name it was kept under', async () => {
  const f = fixture({ groups: [financeServers], endpoints });
  await openGroupEdit(f);
  f.field('alias').input.value = 'Payroll';
  f.server.keepAs = 'Payroll-2';
  await f.save();
  assert.deepEqual(f.toasts, [{ message: '"Payroll" is already in use, so it was saved as "Payroll-2".', kind: 'info' }]);

  const g = fixture({ services: [] });
  await g.context.renderServicesSection(g.section);
  await g.button(g.section, '+ Add service').handlers.click();
  g.field('alias').input.value = 'Wiki';
  const port = g.nodes(g.modal().body).find((n) => n.placeholder === 'port');
  port.value = '8080'; port.handlers.input();
  g.server.keepAs = 'Wiki-2';
  await g.save();
  assert.deepEqual(g.toasts, [{ message: '"Wiki" is already in use, so it was saved as "Wiki-2".', kind: 'info' }]);
});
