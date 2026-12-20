import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// People & Service Accounts, parked during 0.5.2 and fixed before it:
//   - an agent's allowed tools and the Delegations tab take effect only in lab mode, and were shown everywhere;
//   - a tenant with only people added by hand read "not known" forever;
//   - a directory could not be imported from the Console;
//   - a service account could not be edited or deleted, nor given an expiry or applications.
const source = readFileSync(new URL('./peopleaccounts.js', import.meta.url), 'utf8');
const person = {id: 'alice', tenant_id: 'tenant', subject: 'alice', email: 'alice@example.test', source: 'manual', status: 'active'};
const account = {id: 'bot', tenant_id: 'tenant', name: 'CI bot', nhi_type: 'service_account', owner_user_id: 'alice', status: 'active', expires_at: '2027-01-31T00:00:00Z', allowed_application_ids: ['payroll']};
const readOnly = ['admin.identity.read', 'admin.nhi.read', 'admin.delegated_grants.read', 'admin.approval.read', 'admin.tool_call_events.read', 'admin.tenant.read'];

function replies(over = {}) {
  return (method, path) => {
    const body = {
      '/admin/human-identities/sources/health': {tenant_id: 'tenant', status: 'ok', source_count: 1, stale_after_seconds: 86400, sources: [{source: 'hr', status: 'ok'}]},
      '/admin/human-identities/sources': {sources: [{source: 'hr', total: 1, active: 1, expired: 0}]},
      '/admin/human-identities/import-runs': {runs: []},
      '/admin/human-identities': {tenant_id: 'tenant', identities: [person]},
      '/admin/risk-signals?entity_type=user': {entity_type: 'user', tenant_id: 'tenant', high_risk: {}},
      '/admin/non-human-identities': {tenant_id: 'tenant', count: 1, identities: [account]},
      '/admin/non-human-identities/risk': {tenant_id: 'tenant', total: 1, identities: [{id: 'bot', severity: 'medium', signals: ['unused']}]},
      '/admin/policies?limit=1000': {tenant_id: 'tenant', count: 1, policies: [{id: 'pol-agent-bot', tenant_id: 'tenant', status: 'active', conditions: {actor_nhi_id: 'bot'}, allowed_tool_ids: ['read_repo'], action: {decision: 'allow'}}]},
      '/admin/delegated-grants?limit=1000': {grants: [], count: 0},
      '/admin/tenant': {tenant_id: 'tenant'},
      ...over,
    }[path];
    if (body && body.__reply) return body.__reply;
    return body === undefined ? {ok: false, status: 404} : {ok: true, status: 200, body};
  };
}

function fixture({lab = false, permissions, lang = 'en', over = {}, write} = {}) {
  const calls = [], states = [], toasts = [], modals = [], fields = {}, confirms = [], tabs = [];
  function el(tag, attrs = {}, children = []) {
    let text = attrs.text || '';
    const listeners = {};
    const n = {tag, attrs, children: [], disabled: Object.hasOwn(attrs, 'disabled') && attrs.disabled != null, value: attrs.value || '', checked: false,
      appendChild(c) { if (c != null) this.children.push(typeof c === 'object' ? c : el('text', {text: String(c)})); return c; },
      addEventListener(e, fn) { listeners[e] = fn; }, click() { return (listeners.click || attrs.onClick)?.(); },
      getAttribute(k) { return attrs[k]; }, setAttribute(k, v) { attrs[k] = String(v); },
      querySelectorAll(s) { const tags = s.split(','); return this.children.flatMap(c => [c, ...c.querySelectorAll('*')]).filter(c => s === '*' || tags.includes(c.tag)); },
    };
    Object.defineProperty(n, 'textContent', {get() { return text + this.children.map(c => c.textContent).join(''); }, set(v) { text = String(v); this.children = []; }});
    Object.defineProperty(n, 'innerHTML', {set() { n.textContent = ''; }});
    for (const c of [children].flat(Infinity)) n.appendChild(c);
    return n;
  }
  const answer = replies(over);
  const session = {tenant_id: 'tenant'};
  if (permissions) session.permissions = permissions;
  if (lab) session.lab_mode = true;
  const context = vm.createContext({el, bl: b => b[lang], document: {createTextNode: s => el('text', {text: s})}, window: {dsseFormatTime: s => 'at ' + s},
    idpSession: session, operateTenant: '',
    apiFetch: async (method, path, body, plane) => {
      calls.push({method, path, body: body === undefined ? undefined : JSON.parse(JSON.stringify(body)), plane});
      if (method === 'GET') return answer(method, path);
      if (write) return write(method, path, body);
      return {ok: true, status: 200, body: {...body, tenant_id: 'tenant'}};
    },
    uiState: (host, state, message, retry) => { host.innerHTML = ''; states.push({state, message, retry}); },
    freshRender: host => { const n = (host.seq || 0) + 1; host.seq = n; return () => host.seq === n; },
    uiToast: (message, kind) => toasts.push({message, kind}), uiBadge: (text, kind) => el('span', {text, 'data-kind': kind}), emptyBox: text => el('div', {text}),
    uiTabs: (list, active, onChange) => { tabs.push({ids: list.map(t => t.id), active, onChange}); return el('div', {}, list.map(t => el('button', {text: t.label}))); },
    uiField: spec => {
      const input = el(spec.type === 'select' ? 'select' : 'input', {value: spec.value || '', type: spec.type}); let error = '';
      const f = {spec, input, el: el('div', {}, [input]), get: () => spec.type === 'checkbox' ? !!input.checked : String(input.value).trim(), set: v => { input.value = v; },
        validate: () => !spec.required || String(input.value).trim() !== '', focus() {}, setError: v => { error = v; }, error: () => error};
      fields[spec.name] = f; return f;
    },
    uiModal: spec => { const m = {spec, el: el('div', {}, [spec.body, spec.footer]), closed: false, close() { this.closed = true; spec.onClose?.(); }}; modals.push(m); return m; },
    uiConfirm: async spec => { confirms.push(spec); return true; },
  });
  vm.runInContext(source, context);
  return {context, el, host: el('div'), calls, states, toasts, modals, fields, confirms, tabs};
}
const buttons = n => n.querySelectorAll('button').map(b => b.textContent);
const button = (n, text) => n.querySelectorAll('button').find(b => b.textContent === text);
const writes = f => f.calls.filter(c => c.method !== 'GET');
const settle = () => new Promise(resolve => setImmediate(resolve));
const alertText = n => n.querySelectorAll('*').filter(c => c.attrs.role === 'alert').map(c => c.textContent).join(' ');

// ---- C1: lab-only settings ----
test('outside lab mode there is no Delegations tab, no allowed tools and no policy read', async () => {
  for (const lab of [false, true]) {
    const f = fixture({lab, permissions: ['*']});
    const content = f.el('div');
    f.context.renderPeopleView(content); await settle();
    assert.deepEqual(Array.from(f.tabs.at(-1).ids), lab ? ['people', 'accounts', 'delegations', 'activity'] : ['people', 'accounts', 'activity']);
    const g = fixture({lab, permissions: ['*']});
    await g.context.paAccounts(g.host);
    assert.equal(g.calls.some(c => c.path.startsWith('/admin/policies')), lab, 'policies read');
    assert.equal(g.host.textContent.includes('Allowed tools'), lab);
    assert.equal(g.host.textContent.includes('read_repo'), lab);
    assert.doesNotMatch(g.host.textContent, /lab mode/);
    g.context.openAccountForm(g.host);
    assert.equal(Object.hasOwn(g.fields, 'tools'), lab, 'allowed tools field');
  }
});

test('a Delegations tab chosen in lab mode falls back to People once the deployment is not in lab mode', async () => {
  const f = fixture({lab: true, permissions: ['*']});
  const content = f.el('div');
  f.context.renderPeopleView(content); await settle();
  f.tabs.at(-1).onChange('delegations'); await settle();
  assert.equal(f.tabs.at(-1).active, 'delegations');
  f.context.idpSession = {tenant_id: 'tenant', permissions: ['*']};
  f.calls.length = 0;
  f.context.renderPeopleView(content); await settle();
  assert.equal(f.tabs.at(-1).active, 'people');
  assert.ok(f.calls.some(c => c.path === '/admin/human-identities/sources/health'));
  assert.ok(!f.calls.some(c => c.path.startsWith('/admin/delegated-grants')));
});

test('an account added outside lab mode writes no tool boundary', async () => {
  const f = fixture({permissions: ['*']});
  f.context.paAccounts = async () => {};
  f.context.openAccountForm(f.host);
  const m = f.modals.at(-1);
  f.fields.id.input.value = 'new-bot'; f.fields.name.input.value = 'New'; f.fields.owner.input.value = 'alice';
  await button(m.el, 'Add account').click();
  assert.deepEqual(writes(f).map(c => c.path), ['/admin/non-human-identities']);
  assert.equal(m.closed, true);
});

// ---- B3: people added by hand ----
test('a tenant with only people added by hand says so, not "not known"', async () => {
  for (const [lang, want] of [['en', 'Only people added by hand'], ['ja', '手動で追加したユーザーだけ']]) {
    const f = fixture({lang, over: {'/admin/human-identities/sources/health': {tenant_id: 'tenant', status: 'manual_only', source_count: 1, stale_after_seconds: 86400, sources: [{source: 'manual', status: 'manual'}]},
      '/admin/human-identities/sources': {sources: [{source: 'manual', total: 1, active: 1, expired: 0}]}}});
    await f.context.paPeople(f.host);
    const banner = f.host.querySelectorAll('div').find(n => String(n.attrs.class || '').startsWith('pa-health'));
    assert.equal(banner.textContent, want);
    assert.doesNotMatch(banner.attrs.class, /warn/);
    assert.doesNotMatch(f.host.textContent, /not known|不明/);
  }
});

// ---- B4: import from a file ----
test('CSV and JSON files become the people of an import, and the form decides the source', () => {
  const f = fixture();
  assert.deepEqual(JSON.parse(JSON.stringify(f.context.paParseCSV('a,b\r\n"x, y","say ""hi""\nthere"\n\n,\n'))), [['a', 'b'], ['x, y', 'say "hi"\nthere']]);
  const csv = '\uFEFFID,Subject,Email,Department,Phone\nu1,alice,alice@example.test,Sales,123\nu2,bob,,,\n';
  assert.deepEqual(JSON.parse(JSON.stringify(f.context.paPeopleFromFile(csv, 'people.csv'))),
    [{id: 'u1', subject: 'alice', email: 'alice@example.test', department: 'Sales'}, {id: 'u2', subject: 'bob'}]);
  assert.deepEqual(JSON.parse(JSON.stringify(f.context.paPeopleFromFile('[{"id":"u1","subject":"alice","source":"elsewhere"}]', 'p.json'))), [{id: 'u1', subject: 'alice'}]);
  assert.deepEqual(JSON.parse(JSON.stringify(f.context.paPeopleFromFile('{"source":"x","identities":[{"id":"u2","subject":"bob"}]}', 'p.txt'))), [{id: 'u2', subject: 'bob'}]);
  for (const bad of ['name,email\nalice,a@example.test', '{"people":[]}', '[1,2]', '"unterminated']) assert.throws(() => f.context.paPeopleFromFile(bad, 'x.csv'));
});

function importForm(f, {file, source = 'hr', reconcile = false} = {}) {
  f.context.paPeople = async () => { f.reloaded = (f.reloaded || 0) + 1; };
  f.context.openImportForm(f.host, {sources: [{source: 'hr'}, {source: 'manual'}]}, [{source: 'scim'}]);
  const m = f.modals.at(-1);
  f.fields.source.input.value = source;
  f.fields.reconcile.input.checked = reconcile;
  if (file !== null) m.el.querySelectorAll('input').find(n => n.attrs.type === 'file').files = [file || {name: 'people.csv', text: async () => 'id,subject\nu1,alice\nu2,bob\n'}];
  return m;
}
const importReply = (dryRun, upserted = 2, deactivated = 1) => (method, path, body) => ({ok: true, status: 200, body: {tenant_id: 'tenant', source: body.source, dry_run: body.dry_run, upserted, deactivated}});

test('an import is checked with a dry run, confirmed with its counts, then sent to the control plane', async () => {
  const f = fixture({write: (m, p, body) => importReply(body.dry_run)(m, p, body)});
  const m = importForm(f, {reconcile: true});
  const offered = f.fields.source.el.querySelectorAll('option').map(o => o.attrs.value);
  assert.deepEqual(offered, ['hr', 'scim']);
  await button(m.el, 'Import').click();
  const sent = writes(f);
  assert.deepEqual(sent.map(c => [c.path, c.plane, c.body.dry_run, c.body.reconcile_missing, c.body.source]),
    [['/admin/human-identities/import', 'control', true, true, 'hr'], ['/admin/human-identities/import', 'control', false, true, 'hr']]);
  assert.deepEqual(sent[1].body.identities, [{id: 'u1', subject: 'alice'}, {id: 'u2', subject: 'bob'}]);
  assert.equal(f.confirms.at(-1).body, '2 people will be added or updated in "hr". 1 people will be taken off the list.');
  assert.equal(f.confirms.at(-1).danger, true);
  assert.equal(m.closed, true);
  assert.equal(f.toasts.at(-1).kind, 'ok');
  assert.equal(f.reloaded, 1);
  const g = fixture({lang: 'ja', write: (m, p, body) => importReply(body.dry_run, 3, 0)(m, p, body)});
  await button(importForm(g).el, '取り込む').click();
  assert.equal(g.confirms.at(-1).body, '取り込み元「hr」に、3人を追加または更新します。');
  assert.equal(g.toasts.at(-1).message, '3人を取り込みました。');
});

test('an import that is cancelled, refused or not chosen changes nothing', async () => {
  const f = fixture({write: (m, p, body) => importReply(body.dry_run)(m, p, body)});
  f.context.uiConfirm = async () => false;
  await button(importForm(f).el, 'Import').click();
  assert.deepEqual(writes(f).map(c => c.body.dry_run), [true]);
  const g = fixture({write: () => ({ok: false, status: 400, body: {error: 'import human identity at index 1: subject is required'}})});
  const m = importForm(g);
  await button(m.el, 'Import').click();
  assert.equal(writes(g).length, 1);
  assert.match(alertText(m.el), /The values were refused/);
  assert.equal(m.closed, false);
  for (const [options, want] of [[{source: 'manual'}, null], [{file: null}, /Choose a file/], [{file: {name: 'x.csv', text: async () => 'name\nalice'}}, /could not be read/], [{file: {name: 'x.csv', text: async () => 'id,subject\n'}}, /no people/]]) {
    const h = fixture();
    const n = importForm(h, options);
    await button(n.el, 'Import').click();
    assert.equal(writes(h).length, 0);
    if (want) assert.match(alertText(n.el), want); else assert.match(h.fields.source.error(), /added by hand/);
  }
  const k = fixture({write: (m, p, body) => body.dry_run ? importReply(true)(m, p, body) : {ok: false, status: 503}});
  const o = importForm(k);
  await button(o.el, 'Import').click();
  assert.match(alertText(o.el), /may already have been applied/);
});

test('only a role that may change people is offered the import', async () => {
  for (const [permissions, offered] of [[readOnly, false], [['*'], true]]) {
    const f = fixture({permissions});
    await f.context.paPeople(f.host);
    assert.equal(buttons(f.host).includes('Import from a file'), offered);
  }
});

// ---- B5: edit and delete a service account ----
test('a service account is edited in place: only what is shown changes, and the save is checked', async () => {
  const f = fixture({lang: 'ja', permissions: ['*'], write: (m, p, body) => ({ok: true, status: 200, body: {...account, ...body, tenant_id: 'tenant', expires_at: body.expires_at}})});
  await f.context.paAccounts(f.host);
  assert.match(f.host.textContent, /有効期限/);
  assert.match(f.host.textContent, /at 2027-01-31T00:00:00Z/);
  f.context.paAccounts = async () => {};
  await button(f.host, '編集').click();
  const m = f.modals.at(-1);
  assert.equal(f.fields.name.input.value, 'CI bot');
  assert.equal(f.fields.apps.input.value, 'payroll');
  assert.notEqual(f.fields.expires.input.value, '');
  f.fields.name.input.value = 'Build bot'; f.fields.expires.input.value = ''; f.fields.apps.input.value = 'payroll, crm, crm';
  await button(m.el, '保存').click();
  const [patch] = writes(f);
  assert.equal(patch.method, 'PATCH');
  assert.equal(patch.path, '/admin/non-human-identities/bot');
  assert.deepEqual(patch.body, {name: 'Build bot', nhi_type: 'service_account', owner_user_id: 'alice', expires_at: null, allowed_application_ids: ['payroll', 'crm']});
  assert.equal(m.closed, true);
  assert.equal(f.toasts.at(-1).message, 'アカウントを保存しました。');
  // A reply that does not carry what was saved is not called saved.
  const g = fixture({permissions: ['*'], write: () => ({ok: true, status: 200, body: {...account, tenant_id: 'tenant'}})});
  g.context.paAccounts = async () => {};
  g.context.openAccountEditForm(g.host, account);
  const n = g.modals.at(-1);
  g.fields.name.input.value = 'Build bot';
  await button(n.el, 'Save').click();
  assert.equal(n.closed, false);
  assert.match(alertText(n.el), /unconfirmed; it may already be saved/);
  assert.equal(g.toasts.length, 0);
});

test('the applications an account may use are chosen from the tenant\'s applications when they can be read', async () => {
  const f = fixture({permissions: ['*'], over: {'/admin/applications?limit=1000': {applications: [{application_id: 'payroll', name: 'Payroll'}, {application_id: 'crm', name: 'CRM'}], count: 2}},
    write: (m, p, body) => ({ok: true, status: 200, body: {...account, ...body, tenant_id: 'tenant'}})});
  f.context.paAccounts = async () => {};
  f.context.openAccountEditForm(f.host, {...account, allowed_application_ids: ['payroll', 'retired-app']});
  await settle(); await settle();
  const m = f.modals.at(-1);
  const boxes = m.el.querySelectorAll('input').filter(n => n.attrs.type === 'checkbox');
  assert.deepEqual(boxes.map(b => [b.attrs.value, b.checked]), [['payroll', true], ['crm', false], ['retired-app', true]]);
  assert.match(m.el.textContent, /Payroll/);
  boxes[1].checked = true; boxes[2].checked = false;
  await button(m.el, 'Save').click();
  assert.deepEqual(writes(f)[0].body.allowed_application_ids, ['payroll', 'crm']);
});

test('a service account is deleted after a confirmation that says what happens', async () => {
  const f = fixture({permissions: ['*'], write: (m, p) => ({ok: true, status: 200, body: {...account, status: 'revoked', removed_at: '2026-12-19T00:00:00Z'}})});
  await f.context.paAccounts(f.host);
  f.context.paAccounts = async () => { f.reloaded = true; };
  f.context.uiConfirm = async spec => { f.confirms.push(spec); return false; };
  await button(f.host, 'Delete').click();
  assert.equal(writes(f).length, 0);
  assert.match(f.confirms.at(-1).body, /stops working on every DSSE Edge\. Its ID cannot be used again\./);
  f.context.uiConfirm = async () => true;
  await button(f.host, 'Delete').click();
  assert.deepEqual(writes(f).map(c => [c.method, c.path]), [['DELETE', '/admin/non-human-identities/bot']]);
  assert.equal(f.toasts.at(-1).message, 'Service account deleted.');
  assert.equal(f.reloaded, true);
  const g = fixture({permissions: ['*'], write: () => ({ok: true, status: 200, body: {...account, status: 'active'}})});
  await g.context.paAccounts(g.host);
  await button(g.host, 'Delete').click();
  assert.match(alertText(g.host), /could not be confirmed/);
  assert.equal(g.toasts.length, 0);
});

test('a role that may only read is offered neither edit nor delete', async () => {
  const f = fixture({permissions: readOnly});
  await f.context.paAccounts(f.host);
  assert.ok(!buttons(f.host).includes('Edit'));
  assert.ok(!buttons(f.host).includes('Delete'));
});

test('a new account carries its expiry and applications, and a deleted account\'s ID is refused in words', async () => {
  const f = fixture({permissions: ['*']});
  f.context.paAccounts = async () => {};
  f.context.openAccountForm(f.host);
  const m = f.modals.at(-1);
  f.fields.id.input.value = 'new-bot'; f.fields.name.input.value = 'New'; f.fields.owner.input.value = 'alice';
  f.fields.expires.input.value = '2027-02-01T09:30'; f.fields.apps.input.value = 'payroll';
  await button(m.el, 'Add account').click();
  const [post] = writes(f);
  assert.equal(post.body.expires_at, new Date('2027-02-01T09:30').toISOString().replace(/\.\d{3}Z$/, 'Z'));
  assert.deepEqual(post.body.allowed_application_ids, ['payroll']);
  const g = fixture({lang: 'ja', permissions: ['*'], write: () => ({ok: false, status: 409, body: {error: 'service account "old" was deleted; its ID cannot be used again', code: 'account_removed', value: 'old'}})});
  g.context.paAccounts = async () => {};
  g.context.openAccountForm(g.host);
  const n = g.modals.at(-1);
  g.fields.id.input.value = 'old'; g.fields.name.input.value = 'Old'; g.fields.owner.input.value = 'alice';
  await button(n.el, '追加').click();
  assert.match(alertText(n.el), /この ID は、削除したアカウントが使っていたため、もう使えません。/);
});
