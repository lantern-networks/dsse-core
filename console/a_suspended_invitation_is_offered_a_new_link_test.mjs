import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

// An administrator suspended before signing in could only be deleted and invited again: reactivating such an
// account is refused (it has no password or authenticator) and re-inviting it was refused too. The server now
// invites it again, and its row offers that (リンクを再発行) instead of a reactivation that cannot work.
const read = name => readFileSync(new URL('./' + name, import.meta.url), 'utf8');

function node(tag, attrs = {}, children = []) {
  const n = {tag, ...attrs, children: [], handlers: {},
    appendChild(c) { if (c != null) this.children.push(c); return c; },
    addEventListener(k, f) { this.handlers[k] = f; }, querySelector() { return null; }, querySelectorAll() { return []; }};
  Object.defineProperty(n, 'innerHTML', {get() { return ''; }, set() { n.children = []; }});
  for (const c of [children].flat(Infinity)) if (c != null) n.children.push(typeof c === 'string' ? {text: c, children: []} : c);
  return n;
}
const all = n => [n, ...((n && n.children) || []).flatMap(all)];
const labels = n => all(n).filter(x => x.tag === 'button').map(b => b.text);

function screen(lang, file, admins, calls) {
  const c = vm.createContext({
    bl: x => x[lang], el: node, uiBadge: t => node('badge', {text: t}), uiState: () => {}, freshRender: () => () => true,
    document: {createTextNode: t => ({text: t, children: []})}, uiToast: () => {}, uiConfirm: async () => true,
    uiModal: opts => ({...opts, close() {}}), window: {dsseFormatTime: v => v}, localStorage: {getItem: () => ''},
    idpSession: {principal_id: 'adm_me', permissions: ['*']}, operateTenant: '', encodeURIComponent,
    apiFetch: async (method, path, body, ...rest) => {
      calls.push({method, path, body});
      if (path === '/admin/tenants') return {ok: true, body: {tenants: [{tenant_id: 'op', is_operator: true}]}};
      if (method === 'POST' && path === '/admin/admins/invite') return {ok: true, body: {invitation: {to: body.email, link: 'https://example.invalid/activate', body: 'x'}}};
      return {ok: true, body: {admins}};
    },
  });
  vm.runInContext(read(file), c);
  return c;
}

const admins = [
  {principal_id: 'adm_1', email: 'never@example.invalid', roles: ['tenant_admin'], status: 'suspended', activated: false},
  {principal_id: 'adm_2', email: 'used@example.invalid', roles: ['tenant_admin'], status: 'suspended', activated: true},
  {principal_id: 'adm_3', email: 'older-server@example.invalid', roles: ['tenant_admin'], status: 'suspended'},
];

test('a suspended administrator who never signed in is offered a new link, not a reactivation', async () => {
  for (const [lang, newLink, reactivate] of [['ja', 'リンクを再発行', '再開'], ['en', 'New link', 'Reactivate']]) {
    const calls = [];
    const c = screen(lang, 'administrators.js', admins, calls);
    const host = node('div'); host.isConnected = true;
    await c.renderAdminList(host);
    const rows = all(host).filter(x => x.tag === 'tr').slice(1);
    assert.ok(labels(rows[0]).includes(newLink) && !labels(rows[0]).includes(reactivate), 'never signed in');
    assert.ok(!labels(rows[1]).includes(newLink) && labels(rows[1]).includes(reactivate), 'signed in before');
    // A server that does not say whether the account was activated keeps the reactivation it always offered.
    assert.ok(!labels(rows[2]).includes(newLink) && labels(rows[2]).includes(reactivate), 'not said');
    await all(rows[0]).find(x => x.tag === 'button' && x.text === newLink).onClick();
    assert.deepEqual(JSON.parse(JSON.stringify(calls.filter(x => x.method === 'POST'))), [{method: 'POST', path: '/admin/admins/invite', body: {email: 'never@example.invalid', roles: ['tenant_admin']}}]);
  }
});

test('the operators screen offers the same to a suspended operator who never signed in', async () => {
  const c = screen('ja', 'operators.js', admins, []);
  const host = node('div');
  await c.renderOperatorList(host, node('div'));
  const rows = all(host).filter(x => x.tag === 'tr').slice(1);
  const byEmail = email => rows.find(r => JSON.stringify(all(r).map(x => x.text)).includes(email));
  assert.ok(labels(byEmail('never@example.invalid')).includes('リンクを再発行'));
  assert.ok(labels(byEmail('used@example.invalid')).includes('再開'));
});

test('a refused reactivation of such an account points at the new link', () => {
  const c = screen('ja', 'administrators.js', [], []);
  assert.equal(c.adminAccountRefusal({ok: false, status: 400, body: {error: 'account has not completed activation and cannot be set active'}}),
    '招待のリンクから一度もサインインしていないため、再開できません。代わりに「リンクを再発行」で新しいリンクを渡してください。');
});
