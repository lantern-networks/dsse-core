import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

// Defects a reader met on the operator's and the administration screens while the help was written (0.5.2): a role
// picker that offered only the older name, buttons the server always refuses, refusals in the server's English,
// and sentences that said something the code does not do. Each test drives the screen and reads what it shows.

const read = name => readFileSync(new URL('./' + name, import.meta.url), 'utf8');

// A small stand-in for the DOM: enough for el/uiBadge/uiModal/uiField to build trees a test can read.
function node(tag, attrs = {}, children = []) {
  const n = {tag, ...attrs, children: [], handlers: {}, classList: {add() {}, remove() {}, toggle() {}},
    appendChild(c) { if (c != null) this.children.push(c); return c; },
    addEventListener(k, f) { this.handlers[k] = f; },
    replaceChild(nu, old) { this.children[this.children.indexOf(old)] = nu; },
    get firstChild() { return this.children[0]; },
    querySelector() { return null; }, querySelectorAll() { return []; }};
  Object.defineProperty(n, 'innerHTML', {get() { return ''; }, set() { n.children = []; }});
  for (const c of [children].flat(Infinity)) if (c != null) n.children.push(typeof c === 'string' ? {text: c, children: []} : c);
  return n;
}
const all = n => [n, ...((n && n.children) || []).flatMap(all)];
const text = n => all(n).map(x => (x.textContent !== undefined ? x.textContent : x.text) || '').join(' ');
const buttons = n => all(n).filter(x => x.tag === 'button');
const button = (n, label) => buttons(n).find(b => b.text === label);
const click = b => (b.onClick || b.handlers.click)();

function context(lang, extra = {}) {
  const toasts = [], modals = [];
  const c = vm.createContext({
    bl: x => x[lang], el: node, uiBadge: (t, kind) => node('badge', {text: t, kind}), uiState: (h, kind, message) => { h.state = {kind, message}; },
    freshRender: () => () => true, document: {createTextNode: t => ({text: t, children: []}), getElementById: () => node('div')},
    uiToast: (message, kind) => toasts.push({message, kind}), uiConfirm: async () => true,
    uiModal: opts => { const m = {...opts, closed: false, close() { m.closed = true; }}; modals.push(m); return m; },
    uiField: spec => { const f = {spec, value: spec.value, el: node('field', {text: spec.label}), get() { return this.value; }, set(v) { this.value = v; },
      validate() { return spec.validate ? !spec.validate(this.value) : true; }, setError(m) { this.error = m; }, focus() {}}; f.el.field = f; return f; },
    window: {dsseFormatTime: v => 'T(' + v + ')'}, localStorage: {getItem: () => ''}, encodeURIComponent, navigator: {clipboard: {writeText: async () => {}}},
    setTimeout, Intl, Date,
    ...extra,
  });
  c.toasts = toasts; c.modals = modals;
  return c;
}
function load(c, ...files) { for (const f of files) vm.runInContext(read(f), c); return c; }

// ---------------------------------------------------------------------------------------------------------------
// Administrators

test('an invitation offers 管理者 (tenant_admin) first, and never the older name as a new choice', () => {
  for (const lang of ['en', 'ja']) {
    const c = load(context(lang), 'administrators.js');
    const roles = c.assignableForCaller(['admin', 'analyst', 'approver', 'auditor', 'super_admin']);
    assert.deepEqual(JSON.parse(JSON.stringify(roles)), ['tenant_admin', 'analyst', 'approver', 'auditor']);
    assert.equal(c.roleLabelBL(roles[0]), lang === 'ja' ? '管理者' : 'Administrator');
    assert.ok(!roles.includes('admin'));
  }
});

test('the operator role is not offered inside a customer\'s tenant, even to an operator', () => {
  const c = load(context('en', {hasCrossTenantAdmin: () => true}), 'administrators.js');
  assert.ok(c.assignableForCaller(['admin', 'super_admin']).includes('super_admin'));
  vm.runInContext('var operateTenant = "tenant_customer";', c);
  assert.ok(!c.assignableForCaller(['admin', 'super_admin']).includes('super_admin'));
});

test('a first administrator seated as tenant_admin can have that role changed, and the older name stays removable', async () => {
  const c = load(context('ja', {apiFetch: async () => ({ok: true, body: {api_token_roles: [{role: 'admin'}, {role: 'analyst'}, {role: 'auditor'}]}})}), 'administrators.js');
  await c.openRolesForm({principal_id: 'adm_1', email: 'a@example.invalid', roles: ['tenant_admin', 'admin']}, node('div'));
  const boxes = all(c.modals.at(-1).body[1]).filter(x => x.tag === 'input');
  const by = r => boxes.find(b => b.value === r);
  assert.equal(by('tenant_admin').disabled, false);
  assert.equal(by('admin').disabled, false);
  assert.doesNotMatch(text(c.modals.at(-1).body[1]), /変更できません/);
});

test('the analyst and auditor hints say what each can read', () => {
  const c = load(context('ja'), 'administrators.js');
  assert.match(c.roleHintBL('analyst'), /ユーザー、管理者、API トークンは見られません/);
  assert.match(c.roleHintBL('auditor'), /ユーザー、管理者、API トークンも見られます/);
  assert.doesNotMatch(c.roleHintBL('analyst'), /すべてを見られます/);
});

async function adminList(session, admins) {
  const c = load(context('ja', {idpSession: session, apiFetch: async () => ({ok: true, body: {admins}})}), 'administrators.js');
  const host = node('div'); host.isConnected = true;
  await c.renderAdminList(host);
  const view = node('div'); c.renderAdministratorsView(view);
  return {c, rows: all(host).filter(x => x.tag === 'tr').slice(1), view};
}

test('a role that can only read administrators is offered no button the server refuses', async () => {
  const {rows, view} = await adminList({principal_id: 'adm_me', permissions: ['admin.accounts.read']},
    [{principal_id: 'adm_1', email: 'a@example.invalid', roles: ['tenant_admin'], status: 'active'}]);
  assert.equal(buttons(rows[0]).length, 0);
  assert.equal(button(view, '+ 管理者を招待'), undefined);
});

test('the signed-in administrator\'s own row says it cannot be removed', async () => {
  const {rows} = await adminList({principal_id: 'adm_me', permissions: ['admin.accounts.read', 'admin.accounts.write']}, [
    {principal_id: 'adm_me', email: 'me@example.invalid', roles: ['tenant_admin'], status: 'active'},
    {principal_id: 'adm_2', email: 'other@example.invalid', roles: ['tenant_admin'], status: 'active'}]);
  const own = button(rows[0], '削除'), other = button(rows[1], '削除');
  assert.equal(own.disabled, true);
  assert.match(own.title, /自分のアカウントは削除できません/);
  assert.equal(other.disabled, undefined);
});

test('the account refusals are said in Japanese, without the server\'s English or a status code', () => {
  const c = load(context('ja'), 'administrators.js');
  const said = (status, error, extra = {}) => c.adminAccountRefusal({ok: false, status, body: {error, ...extra}});
  assert.equal(said(409, 'an administrator cannot delete their own account'), '自分のアカウントは削除できません。');
  assert.match(said(409, 'cannot delete the last administrator able to manage admins in this tenant'), /管理者を招待したり削除したりできる人がいないため、削除できません/);
  assert.match(said(409, 'cannot suspend the last administrator able to manage admins in this tenant', {}), /停止できません/);
  assert.match(said(409, 'this role change would leave the tenant without an administrator able to manage admins'), /管理者を招待したり削除したりできる人がいなくなります/);
  assert.equal(said(403, 'admin permission admin.accounts.write is required'), 'この操作をする権限がありません。');
  assert.match(said(400, 'account has not completed activation and cannot be set active'), /再開できません/);
  assert.equal(said(418, 'something new'), 'サーバーが受け付けませんでした。');
  for (const s of [said(403, 'admin permission admin.accounts.write is required'), said(409, 'an administrator cannot delete their own account')]) {
    assert.doesNotMatch(s, /admin\.|HTTP|[a-z]{4,}/);
  }
  // The operator screen names its own people.
  assert.match(c.adminAccountRefusal({ok: false, status: 409, body: {error: 'cannot delete the last administrator able to manage admins in this tenant'}}, 'operator'), /最後のオペレーターは削除できません/);
});

// ---------------------------------------------------------------------------------------------------------------
// Operators

async function operatorList(session, admins, calls = []) {
  const c = load(context('ja', {idpSession: session, apiFetch: async (method, path, body, plane, sig, tenant) => {
    calls.push({method, path, body, tenant});
    if (path === '/admin/tenants') return {ok: true, body: {tenants: [{tenant_id: 'tenant_op', is_operator: true}]}};
    if (method === 'GET') return {ok: true, body: {admins}};
    return {ok: true, status: 201, body: {invitation: {to: body.email, subject: 'S', body: 'B', link: 'https://example.invalid/i', ttl_hours: 24}}};
  }}), 'administrators.js', 'operators.js');
  const host = node('div');
  await c.renderOperatorList(host, node('div'));
  return {c, rows: all(host).filter(x => x.tag === 'tr').slice(1), calls};
}

test('an invited operator is offered a new link, not a reactivation the server refuses', async () => {
  const calls = [];
  const {rows, c} = await operatorList({principal_id: 'adm_me'}, [
    {principal_id: 'adm_new', email: 'new@example.invalid', roles: ['super_admin', 'admin'], status: 'pending_activation'},
    {principal_id: 'adm_me', email: 'me@example.invalid', roles: ['super_admin', 'admin'], status: 'active'},
    {principal_id: 'adm_old', email: 'old@example.invalid', roles: ['super_admin', 'admin'], status: 'suspended'}], calls);
  assert.equal(button(rows[0], '再開'), undefined);
  const reissue = button(rows[0], 'リンクを再発行');
  assert.ok(reissue);
  assert.ok(button(rows[2], '再開'), 'a suspended operator is still reactivated');
  await click(reissue);
  const invite = calls.find(x => x.method === 'POST');
  assert.equal(invite.path, '/admin/admins/invite');
  assert.equal(invite.tenant, 'tenant_op');
  assert.deepEqual(JSON.parse(JSON.stringify(invite.body)), {email: 'new@example.invalid', roles: ['super_admin', 'admin']});
  assert.match(c.modals.at(-1).title, /招待を作成しました/);
});

test('the operator\'s own row says it cannot be removed', async () => {
  const {rows} = await operatorList({principal_id: 'adm_me'}, [
    {principal_id: 'adm_me', email: 'me@example.invalid', status: 'active'},
    {principal_id: 'adm_2', email: 'two@example.invalid', status: 'active'}]);
  const own = button(rows[0], '削除');
  assert.equal(own.disabled, true);
  assert.match(own.title, /自分のアカウントは削除できません/);
  assert.equal(button(rows[1], '削除').disabled, undefined);
});

test('an operator removal the server refuses is said in Japanese', async () => {
  const c = load(context('ja', {apiFetch: async (m, path) => path === '/admin/tenants'
    ? {ok: true, body: {tenants: [{tenant_id: 'tenant_op', is_operator: true}]}}
    : {ok: false, status: 409, body: {error: 'an administrator cannot delete their own account'}}}), 'administrators.js', 'operators.js');
  await c.removeOperator(node('div'), node('div'), {email: 'me@example.invalid'}, 'adm_me');
  assert.equal(c.toasts.at(-1).message, '自分のアカウントは削除できません。');
});

// ---------------------------------------------------------------------------------------------------------------
// Tenants and the setup checklist

test('a deletion the server refuses says it was not deleted, and why', async () => {
  const c = load(context('ja', {idpSession: {tenant_id: 'op', principal_id: 'adm'}, answeringForTheDeployment: () => true,
    apiFetch: async () => ({ok: false, status: 409, body: {error: 'organization "tenant_x" is under a legal hold, so it cannot be deleted; lift the hold first (DELETE /admin/legal-hold)'}})}),
  'administrators.js', 'organizations.js');
  c.renderOrgList = () => {}; c.renderDeletedOrgs = () => {};
  await c.removeOrg({tenant_id: 'tenant_x', display_name: 'X Corp', incarnation: 'i'}, {isConnected: true});
  const said = c.toasts.at(-1).message;
  assert.match(said, /^削除できませんでした。/);
  assert.match(said, /リーガルホールド中/);
  assert.match(said, /「ログと監査」/);
  assert.doesNotMatch(said, /確かめられませんでした|legal-hold|DELETE/);
});

test('editing a tenant chooses its regions and time zone instead of typing them', async () => {
  const posts = [];
  const c = load(context('ja', {deploymentRegions: async () => ['region-a', 'region-b'],
    saveTenantWithFleetConfirmation: async (path, body) => { posts.push({path, body}); return {ok: true}; },
    renderOrganizationsView: () => {}}), 'tenantsettings.js', 'organizations.js');
  await c.openOrgForm(node('div'), {tenant_id: 'tenant_x', display_name: 'tenant_x', status: 'active', plan: '', home_region: 'region-a',
    allowed_regions: ['region-a', 'region-old'], timezone: 'Asia/Tokyo'});
  const m = c.modals.at(-1);
  const boxes = all({children: m.body}).filter(x => x.tag === 'input' && x.type === 'checkbox');
  assert.deepEqual(boxes.map(b => b.value), ['region-a', 'region-b', 'region-old'], 'reported regions, and the one saved before');
  assert.deepEqual(boxes.map(b => b.checked), [true, false, true]);
  const name = m.body[0].field, zone = m.body[1].field;
  assert.equal(name.spec.value, '', 'an unnamed tenant does not show its identifier as its name');
  assert.ok(zone.spec.options.some(o => o.value === 'Asia/Tokyo' && /^東京（UTC\+9）$/.test(o.label)));
  boxes[1].checked = true;
  await m.footer[1].handlers.click();
  assert.equal(posts.length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(posts[0].body.allowed_regions)), ['region-a', 'region-b', 'region-old']);
  assert.equal(posts[0].body.timezone, 'Asia/Tokyo');
  assert.equal(posts[0].body.display_name, 'tenant_x', 'left empty, the name stays as it was');
});

async function checklist(items, extra = {}) {
  const entered = [], here = [];
  const c = load(context('ja', {enterTenantAndOpen: (t, g) => entered.push(g),
    apiFetch: async (m, path, body, plane) => path === '/admin/organization-setup'
      ? {ok: true, body: {tenant_id: 't1', measured_on: 'cp', items}}
      : (extra.access ? {ok: true, body: extra.access} : {ok: false, status: 404})}), 'tenantsettings.js', 'organizationsetup.js');
  const host = node('div');
  c.renderOrganizationSetup(host, 't1', () => {}, {openHere: w => here.push(w)});
  await new Promise(r => setTimeout(r, 0)); await new Promise(r => setTimeout(r, 0));
  return {c, host, entered, here};
}

test('checklist items set on Tenants or Licensing & Seats open there, without entering the tenant', async () => {
  const items = ['registry', 'identity', 'regions', 'seats', 'features', 'policy'].map(key => ({key, state: 'missing', values: {}}));
  const f = await checklist(items);
  for (const label of ['「テナント」を開く', 'テナントを編集', '「ライセンスとシート」を開く', '「インターネットアクセス」を開く']) {
    for (const b of buttons(f.host).filter(x => x.text === label)) click(b);
  }
  assert.deepEqual(f.here, ['tenants', 'edit', 'edit', 'licensing', 'licensing']);
  assert.deepEqual(f.entered, ['egress-rules'], 'only screens that exist inside the tenant are entered');
  assert.doesNotMatch(text(f.host), /「テナント設定」を開く/);
});

test('the checklist names an unnamed tenant without its identifier, and its clock by city', async () => {
  const f = await checklist([
    {key: 'identity', state: 'missing', values: {name: 'tenant_7f3a', timezone: ''}},
    {key: 'seats', state: 'missing', values: {}},
    {key: 'device_identity', state: 'not_here'}]);
  const shown = text(f.host);
  assert.doesNotMatch(shown, /tenant_7f3a/);
  assert.match(shown, /名前がありません/);
  assert.doesNotMatch(shown, /確認できません|上限を設けます|何台でも/);
  assert.match(shown, /不明/);
  assert.equal(f.c.setupDetail({key: 'identity', state: 'done', values: {name: 'Acme', timezone: 'Asia/Tokyo'}}), 'Acme・東京（UTC+9）');
});

test('a tenant that does not let the operator run it is not offered "Let the operator run it"; its administrators grant it', async () => {
  const f = await checklist([{key: 'delegation', state: 'missing', values: {}}], {access: {managed: false, operator_may_enable: false}});
  await new Promise(r => setTimeout(r, 0));
  assert.equal(button(f.host, 'オペレーターに任せる'), undefined);
  assert.match(text(f.host), /運用を任せる設定は、テナントの管理者が「オペレーターのアクセス」で行います。/);
});

// ---------------------------------------------------------------------------------------------------------------
// Licensing & Seats

function licensingContext(lang, body, extra = {}) {
  const c = load(context(lang, {answeringForTheDeployment: () => true, uiSeatsInUse: n => String(n),
    apiFetch: async () => ({ok: true, body}), ...extra}), 'licensing.js');
  return c;
}

test('the per-tenant reasons are said in Japanese', () => {
  const c = licensingContext('ja', {});
  assert.equal(c.licensingReason('this tenant has 12 device(s) against a quota of 10; existing devices are unaffected'), '割り当て10台に対して、12台を登録しています。');
  assert.equal(c.licensingReason('no valid licence is installed; enrolment is held until one is applied'), '有効なライセンスがありません。');
  assert.match(c.licensingReason('past its quota of 10 (using 10); the quota alerts and does not refuse'), /新しい端末も登録できます/);
  assert.match(c.licensingReason('the licence stopped admitting new devices on 2027-01-31T00:00:00Z; existing devices are unaffected'), /ライセンスによる新しい端末の登録が止まりました/);
});

test('taking seats back says what happens: no allowance, not "cannot enrol"', async () => {
  let asked;
  const c = licensingContext('ja', {}, {uiConfirm: async o => { asked = o; return false; }});
  await c.removeAllocation({tenant_id: 'tenant_x', display_name: 'X Corp', used: 3}, node('div'), node('div'));
  assert.match(asked.body, /「X Corp」への割り当てをやめます/);
  assert.match(asked.body, /割り当てでは制限されなくなります/);
  assert.doesNotMatch(asked.body, /新しい登録はできません|tenant_x/);
  const en = licensingContext('en', {}, {uiConfirm: async o => { asked = o; return false; }});
  await en.removeAllocation({tenant_id: 'tenant_x', display_name: 'X Corp', used: 3}, node('div'), node('div'));
  assert.doesNotMatch(asked.body, /tenant_x/);
});

test('a deployment that uses no licence offers neither applying one nor giving seats', async () => {
  const content = node('div');
  const c = licensingContext('ja', {licensed: false, enforced: false, tenants: [{tenant_id: 't1', display_name: 'One', allocated: 0, used: 2}]});
  c.renderLicensingView(content);
  await new Promise(r => setTimeout(r, 0));
  const apply = button(content, 'ライセンスを適用');
  assert.equal(apply.disabled, true);
  assert.match(apply.title, /ライセンスを使わない設定/);
  const give = button(content, 'テナントにシートを割り当てる');
  assert.equal(give.disabled, true);
  assert.equal(button(content, 'シート数を変更').disabled, true);
  assert.doesNotMatch(text(content), /ライセンスを適用するのは/);
});

test('a licensed deployment still offers both', async () => {
  const content = node('div');
  const c = licensingContext('ja', {licensed: true, enforced: true, seats: 10, unallocated: 5, tenants: [{tenant_id: 't1', display_name: 'One', allocated: 5, used: 2}]});
  c.renderLicensingView(content);
  await new Promise(r => setTimeout(r, 0));
  assert.notEqual(button(content, 'ライセンスを適用').disabled, true);
  assert.equal(button(content, 'テナントにシートを割り当てる').disabled, undefined);
});

test('a seat change below current use does not claim new devices are refused', async () => {
  const c = licensingContext('ja', {licensed: true, seats: 10, unallocated: 5}, {
    apiFetch: async (m) => m === 'POST' ? {ok: true, body: {below_current_use: true}} : {ok: true, body: {}}});
  await c.openAllocate({tenant_id: 't1', display_name: 'One', allocated: 5, used: 6}, {unallocated: 5}, node('div'), node('div'));
  const m = c.modals.at(-1);
  m.body[0].field.value = '3';
  await m.footer[1].handlers.click();
  assert.match(c.toasts.at(-1).message, /「登録できるか」に表示されます/);
  assert.doesNotMatch(c.toasts.at(-1).message, /新しい登録はできません/);
});

test('licence and seat refusals are said in Japanese', () => {
  const c = licensingContext('ja', {});
  assert.match(c.licensingRefusal({ok: false, status: 409, body: {error: 'the allocations would exceed the licensed pool: 8 already allocated to other tenants, 10 in the pool'}}),
    /ライセンスの10シートのうち、8シートはほかのテナントに割り当て済みです/);
  assert.match(c.licensingRefusal({ok: false, status: 400, body: {error: 'licence is not signed by any accepted vendor key'}}, true), /署名を検証できませんでした/);
  assert.match(c.licensingRefusal({ok: false, status: 400, body: {error: 'no vendor public key configured; a licence cannot be verified'}}, true), /ライセンスを使わない設定/);
  assert.equal(c.licensingRefusal({ok: false, status: 404, body: {error: 'no allocation for that tenant'}}), 'このテナントには、割り当てがありません。');
});

test('inside one tenant the screen shows that tenant\'s row only', async () => {
  const content = node('div');
  const c = licensingContext('en', {licensed: true, seats: 10, tenants: [
    {tenant_id: 't1', display_name: 'One', allocated: 5, used: 2}, {tenant_id: 't2', display_name: 'Two', allocated: 5, used: 1}]},
  {answeringForTheDeployment: () => false});
  vm.runInContext('var operateTenant = "t1";', c);
  c.renderLicensingView(content);
  await new Promise(r => setTimeout(r, 0));
  assert.match(text(content), /One/);
  assert.doesNotMatch(text(content), /Two/);
});

// ---------------------------------------------------------------------------------------------------------------
// The operator's Overview

test('"Devices can update to" names the kind of device and the version, not platform codes', async () => {
  const ar = read('agentreleases.js');
  const slice = start => { const at = ar.indexOf(start); let depth = 0, i = ar.indexOf(start.startsWith('const') ? '[' : '{', at);
    const [open, close] = start.startsWith('const') ? ['[', ']'] : ['{', '}'];
    for (; i < ar.length; i++) { if (ar[i] === open) depth++; else if (ar[i] === close && --depth === 0) break; } return ar.slice(at, i + 1) + ';'; };
  const manifest = (platform, arch, version) => ({payload_b64: Buffer.from(JSON.stringify({platform, arch, version})).toString('base64')});
  const host = node('div');
  host.querySelector = sel => all(host).find(n => n['data-op-dist'] === sel.match(/"([^"]+)"/)[1]);
  const trs = () => all(host).filter(n => n.tag === 'tr' && n['data-op-dist']);
  const c = load(context('ja', {atob: s => Buffer.from(s, 'base64').toString('binary'),
    apiFetch: async (m, path, b, plane, sig, tenant) => path === '/admin/tenants'
      ? {ok: true, body: {tenants: [{tenant_id: 't1', display_name: 'One'}]}}
      : {ok: true, body: {schema_version: 'admin_agent_updates.v1', tenant_id: tenant, request_tenant_id: tenant,
        envelopes: {'windows/amd64': manifest('windows', 'amd64', '0.5.2'), 'darwin/arm64': manifest('darwin', 'arm64', '0.5.2')}, pending: {}}}}),
  'operatorhome.js');
  vm.runInContext(slice('const _AR_TARGETS = [') + slice('function arTargetLabel(') + slice('function arManifestOf('), c);
  for (const tr of [host]) tr.querySelectorAll = () => [];
  const realAppend = host.appendChild.bind(host);
  host.appendChild = x => { realAppend(x); for (const tr of trs()) tr.querySelectorAll = () => tr.children; return x; };
  await c.renderOperatorDistribution(host);
  const shown = text(host);
  assert.match(shown, /Windows（64ビット） 0\.5\.2/);
  assert.match(shown, /Mac（Apple シリコン） 0\.5\.2/);
  assert.doesNotMatch(shown, /windows\/amd64|darwin\/arm64/);
});

test('the Overview\'s buttons use the screens\' own names', () => {
  const src = read('operatorhome.js');
  assert.match(src, /en: "Open Agent Releases"/);
  assert.doesNotMatch(src, /Open Agent distribution|an tenant|"HTTP " \+/);
  assert.match(read('organizations.js'), /en: "Enter tenant", ja: "テナントに入る"/);
  assert.match(src, /en: "Enter tenant", ja: "テナントに入る"/);
});

// ---------------------------------------------------------------------------------------------------------------
// API tokens

test('a token is offered only the roles its maker holds', async () => {
  const body = {api_token_default_role: 'auditor', api_token_roles: [
    {role: 'admin', permissions: ['admin.policy.write']}, {role: 'auditor', permissions: ['admin.logs.read']},
    {role: 'super_admin', permissions: ['admin.tenant.admin', 'admin.platform.write']}]};
  const c = load(context('ja', {idpSession: {permissions: ['admin.policy.write', 'admin.logs.read']}, apiFetch: async () => ({ok: true, body})}), 'administrators.js', 'apitokens.js');
  const options = await c.loadRoleOptions();
  assert.deepEqual(JSON.parse(JSON.stringify(options.map(o => o.value))), ['auditor', 'admin']);
});

test('an expired token says so, every token shows when it ends, and a reader is offered no buttons', async () => {
  const past = '2020-01-01T00:00:00Z', future = '2999-01-01T00:00:00Z';
  const c = load(context('ja', {idpSession: {permissions: ['admin.api_tokens.read']},
    apiFetch: async () => ({ok: true, body: {tokens: [
      {id: 'a', name: 'old', roles: ['auditor'], status: 'active', expires_at: past, created_at: past},
      {id: 'b', name: 'new', roles: ['auditor'], status: 'active', expires_at: future, created_at: past}]}})}), 'administrators.js', 'apitokens.js');
  const host = node('div');
  await c.renderTokList(host);
  const rows = all(host).filter(x => x.tag === 'tr').slice(1);
  assert.match(text(rows[0]), /期限切れ/);
  assert.doesNotMatch(text(rows[0]), /有効(?!期限)/);
  assert.match(text(rows[1]), /T\(2999-01-01T00:00:00Z\)/);
  assert.equal(buttons(host).length, 0);
  assert.match(text(all(host).find(x => x.tag === 'thead')), /有効期限/);
});

test('a token is found by the role name on screen', async () => {
  const c = load(context('ja', {apiFetch: async () => ({ok: true, body: {tokens: [{id: 'a', name: 'ci', roles: ['auditor'], status: 'active'}]}})}), 'administrators.js', 'apitokens.js');
  vm.runInContext('_tokSearch = "監査者";', c);
  const host = node('div');
  await c.renderTokList(host);
  assert.match(text(host), /ci/);
});

test('token refusals are said in Japanese', () => {
  const c = load(context('ja'), 'administrators.js', 'apitokens.js');
  assert.equal(c.tokRefusal({ok: false, status: 403, body: {error: 'a token cannot be given a role you do not hold yourself: super_admin'}}), '自分が持っていないロールは、トークンに付けられません。');
  assert.equal(c.tokRefusal({ok: false, status: 403, body: {error: 'admin permission admin.api_tokens.write is required'}}), 'この操作をする権限がありません。');
});

// ---------------------------------------------------------------------------------------------------------------
// Operator access

test('the operator inside a tenant is not offered acts only the tenant can take', async () => {
  const c = load(context('ja', {signedInAsOperator: () => true, fmtTime: x => x,
    apiFetch: async () => ({ok: true, body: {managed: false, operator_may_enable: false, elevation_requires_approval: true,
      elevations: [{id: 'e1', state: 'active', approval_required: true, started_at: 's', expires_at: 'x'}]}})}), 'operatoraccess.js');
  vm.runInContext('var operateTenant = "tenant_customer";', c);
  const host = node('div');
  await c.loadOperatorAccess(host, node('div'));
  assert.equal(button(host, '承認'), undefined, 'approving is the tenant\'s own act');
  assert.equal(button(host, '任せる').disabled, true);
  assert.equal(button(host, '承認を求めない').disabled, true);
  assert.match(text(host), /承認を求める設定を外せるのは、このテナントの管理者だけです/);
});

test('a tenant\'s own administrator still approves, and the withdrawn delegation does not promise more than it keeps', async () => {
  const c = load(context('ja', {fmtTime: x => x,
    apiFetch: async () => ({ok: true, body: {managed: false, operator_may_enable: false, elevation_requires_approval: true,
      elevations: [{id: 'e1', state: 'active', approval_required: true, started_at: 's', expires_at: 'x'}]}})}), 'operatoraccess.js');
  const host = node('div');
  await c.loadOperatorAccess(host, node('div'));
  assert.ok(button(host, '承認'));
  assert.notEqual(button(host, '任せる').disabled, true);
  const shown = text(host);
  assert.doesNotMatch(shown, /テナントの外の人が、このテナントの設定を変更することはありません/);
  assert.match(shown, /テナントの名前、状態、プラン、リージョンは、この設定にかかわらずオペレーターが変更できます/);
});

test('a role that may not read operator access is told so, not shown a status code', async () => {
  const c = load(context('ja', {apiFetch: async () => ({ok: false, status: 403, body: {error: 'admin permission admin.config.read is required'}})}), 'operatoraccess.js');
  const host = node('div');
  await c.loadOperatorAccess(host, node('div'));
  assert.equal(host.state.message, 'オペレーターのアクセスを見る権限がありません。');
  const view = node('div'); c.renderOperatorAccessView(view);
  assert.match(text(view), /新しいものから50件まで/);
});

// ---------------------------------------------------------------------------------------------------------------
// Tenant settings

async function settings(session, tenant, extra = {}) {
  const posts = [];
  const c = load(context('ja', {idpSession: session, ...extra,
    apiFetch: async (m, path, body) => { if (m === 'GET') return {ok: true, body: {...tenant}}; posts.push(body); return {ok: true, body}; }}),
  'administrators.js', 'tenant_fleet_settings.js', 'tenantsettings.js');
  const root = node('div');
  await c.loadTenantSettings(root, root);
  return {c, root, posts, save: button(root, '保存')};
}

test('an unnamed tenant\'s settings show no identifier, and saving the name empty keeps it', async () => {
  let header = 0;
  const f = await settings({permissions: ['admin.tenant.write']}, {tenant_id: 'tenant_default', display_name: 'tenant_default', timezone: 'Asia/Tokyo'},
    {ensureSignedIn: async () => true, renderTenantIndicator: () => { header++; }});
  const name = all(f.root).find(x => x.tag === 'field' && x.text === '表示名');
  assert.ok(name);
  await f.save.handlers.click();
  assert.equal(f.posts.length, 1);
  assert.equal(f.posts[0].display_name, 'tenant_default');
  assert.equal(header, 1, 'the header is told the name');
  assert.match(f.c.toasts.at(-1).message, /時刻を東京（UTC\+9）で表示します/);
});

test('the time zone hint promises only what the setting does', async () => {
  const src = read('tenantsettings.js');
  assert.doesNotMatch(src, /レポートの「昨日」/);
  const f = await settings({permissions: ['admin.tenant.write']}, {tenant_id: 't', display_name: 'T', timezone: 'UTC'});
  assert.ok(f.c.tenantZoneLabel('Europe/Berlin').startsWith('ベルリン（UTC+'));
  assert.equal(f.c.tenantZoneLabel('Etc/Custom'), 'Etc/Custom', 'a zone set by hand is shown as stored');
});

test('a role that can only read tenant settings sees Save disabled, with the reason', async () => {
  const f = await settings({permissions: ['admin.tenant.read']}, {tenant_id: 't', display_name: 'T', timezone: 'UTC'});
  assert.equal(f.save.disabled, true);
  assert.match(f.save.title, /変更する権限がありません/);
  await f.save.handlers.click();
  assert.equal(f.posts.length, 0);
});

test('a reader with no permission to read tenant settings is told so', async () => {
  const c = load(context('ja', {apiFetch: async () => ({ok: false, status: 403, body: {}})}), 'tenant_fleet_settings.js', 'tenantsettings.js');
  const root = node('div');
  await c.loadTenantSettings(root, root);
  assert.equal(root.state.message, 'テナント設定を見る権限がありません。');
});

// ---------------------------------------------------------------------------------------------------------------
// Creating a tenant

test('the creation wizard says its refusals and notes in Japanese', async () => {
  const c = load(context('ja', {apiFetch: async () => ({ok: false, status: 503, body: {error: 'organization registry is unavailable; invitation was not created'}})}),
    'administrators.js', 'organizationwizard.js');
  const r = await c.inviteFirstAdministrator('t1', 'a@example.invalid');
  assert.equal(r.ok, false);
  assert.doesNotMatch(r.reason, /HTTP|registry|[a-z]{5,}/);
  assert.match(r.reason, /招待を作成できませんでした/);
  const src = read('organizationwizard.js');
  assert.match(src, /最初のルールを書き込めなかったため/);
});
