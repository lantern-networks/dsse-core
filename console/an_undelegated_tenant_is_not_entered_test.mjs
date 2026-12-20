// A tenant that has not let the operator run it refuses every read inside it, so entering it showed screens of
// dashes. The operator is not offered "Enter tenant" for it, on Tenants or on the Overview, and the setup
// checklist does not offer to turn the delegation on: after creation only the tenant's administrators can
// (0.5.2, decision C4).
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
const text = (n) => all(n).map((x) => x.text || '').join(' ');
const tenants = [
  {tenant_id: 't_run', display_name: 'Run by us', status: 'active', operator_managed: true},
  {tenant_id: 't_self', display_name: 'Runs itself', status: 'active'},
];
const rowOf = (host, name) => all(host).find((x) => x.tag === 'tr' && text(x).includes(name));

for (const lang of ['en', 'ja']) {
  const enter = lang === 'en' ? 'Enter tenant' : 'テナントに入る';
  const notDelegated = lang === 'en' ? 'not delegated' : '任されていない';

  test(`Tenants offers "Enter tenant" only for a tenant that lets the operator run it (${lang})`, async () => {
    const c = vm.createContext({el: node, bl: (x) => x[lang], document: {createTextNode: (t) => node('#text', {text: t})},
      uiState() {}, freshRender: () => () => true, uiBadge: (t) => node('badge', {text: t}),
      organizationSetupMerged: async () => null, organizationSetupBadge: () => node('badge', {text: 'setup'}), openOrgSetup() {},
      apiFetch: async (method, path) => (path === '/admin/tenants' ? {ok: true, body: {tenants}} : {ok: false, status: 500})});
    vm.runInContext(read('organizations.js'), c);
    const host = node('div');
    await c.renderOrgList(host);
    await new Promise((r) => setImmediate(r));
    const run = rowOf(host, 'Run by us'), self = rowOf(host, 'Runs itself');
    assert.ok(all(run).some((x) => x.tag === 'button' && x.text === enter));
    assert.ok(!all(self).some((x) => x.tag === 'button' && x.text === enter), 'no way in to a tenant that has not delegated');
    assert.ok(all(self).some((x) => x.tag === 'button'), 'its other actions stay');
    assert.match(text(self), new RegExp(notDelegated));
    assert.doesNotMatch(text(run), new RegExp(notDelegated));
  });

  test(`the Overview offers "Enter tenant" on the same condition, and says why not (${lang})`, async () => {
    const c = vm.createContext({el: node, bl: (x) => x[lang], uiState() {}, freshRender: () => () => true, uiBadge: (t) => node('badge', {text: t}),
      organizationSetupMerged: async () => null, organizationSetupBadge: () => node('badge', {text: 'setup'}), openOrgSetup() {},
      apiFetch: async (method, path) => (path === '/admin/tenants' ? {ok: true, body: {tenants}} : {ok: false, status: 500})});
    vm.runInContext(read('operatorhome.js'), c);
    const host = node('div');
    await c.renderOperatorOrganizations(host);
    const run = rowOf(host, 'Run by us'), self = rowOf(host, 'Runs itself');
    assert.ok(all(run).some((x) => x.tag === 'button' && x.text === enter));
    assert.ok(!all(self).some((x) => x.tag === 'button' && x.text === enter));
    assert.match(text(self), new RegExp(notDelegated));
  });
}

test('the setup checklist does not offer to turn the delegation on, and still hands it back', async () => {
  const calls = [], toasts = [];
  const c = vm.createContext({el: node, bl: (x) => x.ja, uiToast: (m, k) => toasts.push({m, k}),
    apiFetch: async (method, path, body, plane, signal, tenant) => { calls.push({method, path, body, tenant}); return {ok: true, body: {}}; }});
  vm.runInContext(read('organizationsetup.js'), c);
  const off = c.organizationDelegationControl({key: 'delegation', state: 'missing'}, 't_self', () => {});
  assert.equal(all(off).filter((x) => x.tag === 'button').length, 0);
  assert.equal(text(off).trim(), '運用を任せる設定は、テナントの管理者が「オペレーターのアクセス」で行います。');
  assert.equal(calls.length, 0, 'nothing is asked to decide what to offer');
  const on = c.organizationDelegationControl({key: 'delegation', state: 'done'}, 't_run', () => {});
  const back = all(on).find((x) => x.tag === 'button');
  assert.equal(back.text, '運用をテナントに戻す');
  for (const f of back.listeners.click) await f();
  assert.deepEqual(JSON.parse(JSON.stringify(calls)), [{method: 'PUT', path: '/admin/operator-delegation', body: {managed: false}, tenant: 't_run'}]);
  assert.equal(toasts.at(-1).k, 'ok');
  assert.equal(c.setupDelegationRefusal({ok: false, status: 403, body: {error: 'only the own administrators of "t_self" can let the operator run it. An operator chooses the delegation only when creating the organization'}}),
    '運用を任せられるのは、テナントの管理者だけです。');
});

// The setup checklist of a tenant that has not delegated offers no button that enters it (Open Certificates, Open
// Internet Access, Open Administrators, ...): every screen inside it is refused. The operator's own screens still
// open, and the first administrator is invited from the checklist itself, the one act the server lets the operator do.
for (const lang of ['en', 'ja']) {
  test(`the setup checklist of an undelegated tenant enters nothing and invites the first administrator in place (${lang})`, async () => {
    const items = [
      {key: 'registry', state: 'done'}, {key: 'device_identity', state: 'missing', blocking: true},
      {key: 'policy', state: 'done', values: {count: 1}}, {key: 'administrator', state: 'missing', blocking: true},
      {key: 'seats', state: 'missing'}, {key: 'enrolment', state: 'missing'}, {key: 'idp', state: 'missing'},
      {key: 'delegation', state: 'missing'},
    ];
    const entered = [], calls = [], handovers = [], modals = [], fields = {};
    const render = async (delegated, adminState = 'missing') => {
      const c = vm.createContext({el: node, bl: (x) => x[lang], uiState() {}, freshRender: () => () => true, uiBadge: (t) => node('badge', {text: t}),
        uiToast() {}, enterTenantAndOpen: (t, g) => entered.push([t, g]), openInvitationHandover: (inv, opts) => handovers.push({inv, opts}),
        uiModal: (spec) => { const m = {...spec, closed: false, close() { this.closed = true; }}; modals.push(m); return m; },
        uiField: (spec) => { const f = {el: node('input'), value: '', error: '', validate() { this.error = spec.validate(this.value); return !this.error; },
          get() { return this.value; }, focus() {}, setError(e) { this.error = e; }}; fields[spec.name] = f; return f; },
        apiFetch: async (method, path, body, plane, signal, tenant) => {
          calls.push({method, path, body, tenant});
          if (path === '/admin/organization-setup') return {ok: true, body: {tenant_id: 't_self', measured_on: plane,
            items: items.map((i) => (i.key === 'administrator' ? {...i, state: adminState} : i))}};
          if (path === '/admin/admins/invite') return {ok: true, status: 201, body: {invitation: {to: body.email, link: 'https://example.invalid/i'}}};
          return {ok: false, status: 500};
        }});
      vm.runInContext(read('organizationwizard.js'), c);
      vm.runInContext(read('organizationsetup.js'), c);
      const host = node('div');
      c.renderOrganizationSetup(host, 't_self', () => {}, {delegated, openHere() {}});
      for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
      return host;
    };
    const buttons = (host) => all(host).filter((x) => x.tag === 'button').map((x) => x.text);
    const words = lang === 'en'
      ? {certs: 'Open Certificates', rules: 'Open Internet Access', admins: 'Open Administrators', tokens: 'Open Enrolment tokens', idp: 'Open IdP',
         tenants: 'Open Tenants', seats: 'Open Licensing & Seats', invite: 'Invite their administrator', send: 'Invite'}
      : {certs: '「証明書」を開く', rules: '「インターネットアクセス」を開く', admins: '「管理者」を開く', tokens: '「登録トークン」を開く', idp: '「IdP 連携」を開く',
         tenants: '「テナント」を開く', seats: '「ライセンスとシート」を開く', invite: '管理者を招待', send: '招待'};

    // A tenant the operator runs keeps every button, the ones that enter it included.
    const run = buttons(await render(true));
    for (const b of [words.certs, words.rules, words.admins, words.tenants, words.seats]) assert.ok(run.includes(b), b);
    assert.ok(!run.includes(words.invite));

    const self = await render(false);
    const offered = buttons(self);
    for (const b of [words.certs, words.rules, words.admins, words.tokens, words.idp]) assert.ok(!offered.includes(b), 'enters the tenant: ' + b);
    for (const b of [words.tenants, words.seats]) assert.ok(offered.includes(b), 'the operator\'s own screen: ' + b);
    const invite = all(self).find((x) => x.tag === 'button' && x.text === words.invite);
    assert.ok(invite, 'the first administrator is invited from the checklist');

    invite.onClick();
    const dialog = modals.at(-1), send = dialog.footer.find((b) => b.text === words.send);
    fields.email.value = 'not-an-address';
    for (const f of send.listeners.click) await f();
    assert.equal(calls.filter((x) => x.path === '/admin/admins/invite').length, 0, 'an invalid address is not sent');
    fields.email.value = ' first@example.invalid ';
    for (const f of send.listeners.click) await f();
    const sent = calls.filter((x) => x.path === '/admin/admins/invite');
    assert.deepEqual(JSON.parse(JSON.stringify(sent)), [{method: 'POST', path: '/admin/admins/invite', body: {email: 'first@example.invalid', roles: ['tenant_admin']}, tenant: 't_self'}]);
    assert.equal(dialog.closed, true);
    assert.equal(handovers.length, 1);
    assert.equal(handovers[0].opts.onReissue, undefined, 'no second link: the server refuses the operator once the tenant has an administrator');
    assert.deepEqual(entered, [], 'nothing entered the tenant');

    // Once it has an administrator, nothing is left for the operator to do inside it.
    const seated = buttons(await render(false, 'done'));
    assert.ok(!seated.includes(words.invite) && !seated.includes(words.admins));
  });
}

test('the setup dialog tells the checklist whether the tenant lets the operator run it, from operator_managed', () => {
  const asked = [], calls = [];
  const c = vm.createContext({el: node, bl: (x) => x.en, document: {createTextNode: (t) => node('#text', {text: t})},
    uiModal: (spec) => ({...spec, close() {}}), uiBadge: (t) => node('badge', {text: t}),
    renderOrganizationSetup: (host, tenant, onChanged, opts) => asked.push({tenant, delegated: opts.delegated}),
    apiFetch: async (...a) => { calls.push(a); return {ok: false, status: 500}; }});
  vm.runInContext(read('organizations.js'), c);
  const shown = [];
  for (const t of tenants) {
    const before = asked.length;
    let modal;
    c.uiModal = (spec) => (modal = {...spec, close() {}});
    c.openOrgSetup(t, null);
    shown.push({t: t.tenant_id, delegated: asked[before].delegated, note: text(modal.body[0])});
  }
  assert.deepEqual(shown.map((x) => [x.t, x.delegated]), [['t_run', true], ['t_self', false]]);
  assert.equal(shown[0].note.trim(), '');
  assert.match(shown[1].note, /This tenant runs itself\..*invite the first/);
  assert.equal(calls.length, 0, 'nothing is asked to decide it');
});
