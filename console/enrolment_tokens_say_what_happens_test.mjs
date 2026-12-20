import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// Found 2026-12-12 writing the help pages: the Enrolment Tokens screen sent the reader to a fix that does not make
// tokens work, printed the server's English refusals on the Japanese screen, offered approve and revoke to roles
// the server always refuses, took the device group as unchecked free text, and dropped the server's word that a
// token just issued cannot be used yet.
const source = readFileSync(new URL('./enrolmenttokens.js', import.meta.url), 'utf8');
const go = (name) => readFileSync(new URL('../cmd/dsse-edge/' + name, import.meta.url), 'utf8');

function node(tag, props = {}, children = []) {
  const n = {tag, ...props, children: [], listeners: {},
    appendChild(child) { if (child) this.children.push(child); return child; },
    addEventListener(event, fn) { this.listeners[event] = fn; }};
  for (const child of [children].flat(Infinity)) if (child) n.children.push(child);
  Object.defineProperty(n, 'innerHTML', {set() { this.children = []; }});
  return n;
}
const texts = (n) => [n && n.text, n && n.placeholder, ...((n && n.children) || []).flatMap(texts)].filter(Boolean).join(' ');
const buttons = (n) => [...(n && n.tag === 'button' ? [n] : []), ...((n && n.children) || []).flatMap(buttons)];

function load(language = 'ja', extra = {}) {
  const states = [], toasts = [], modals = [], fields = {};
  const c = vm.createContext({
    bl: v => v[language], el: node, uiBadge: text => node('span', {text}),
    uiState: (host, kind, message) => { host.children = []; states.push({kind, message}); host.appendChild(node('div', {text: message})); },
    freshRender: () => () => true, window: {dsseFormatTime: v => String(v)},
    uiToast: (message, kind) => toasts.push({message, kind}),
    uiModal: opts => { const m = {...opts, close() { this.closed = true; }}; modals.push(m); return m; },
    uiField: spec => { const f = {spec, el: node('div', {text: spec.label}), value: spec.value || '',
      get() { return this.value; }, validate: () => true, focus() {}, setError(e) { this.error = e; }}; fields[spec.name] = f; return f; },
    apiFetch: async () => ({ok: true, body: {}}),
    ...extra,
  });
  vm.runInContext(source, c);
  return {c, states, toasts, modals, fields};
}
const said = (r, language = 'ja') => load(language).c.enrolTokenRefusalText(r);

// A tenant with no tokens yet is the one about to issue its first: the empty state used to wipe the warning.
test('the warning that tokens cannot be used names the act that makes them work, even before any token', async () => {
  const f = load('ja', {apiFetch: async (method, path) => path === '/admin/enrolment-tokens'
    ? {ok: true, body: {tokens: [], tenant_warning: 'This node does not enrol devices for "tenant_x".'}}
    : {ok: true, body: {admins: []}}});
  const host = node('div');
  await f.c.renderEnrolTokenList(host);
  const shown = texts(host);
  assert.match(shown, /この配備は、このテナントの端末の身元をまだ発行していません/);
  assert.match(shown, /「証明書」を開き、「このテナントの端末の身元」で「この配備で発行する」を押してください/);
  assert.doesNotMatch(shown, /持っている CA を登録/);
  assert.doesNotMatch(shown, /tenant_x/);
  assert.match(shown, /承認した端末はまだありません/);
  const en = load('en').c.enrolTokensUnusableNotice();
  assert.match(texts(en), /choose “Let this deployment issue them”/);
  assert.doesNotMatch(texts(en), /Register this tenant/);
});

test('the server\'s word that a token just issued cannot be used yet is shown with the token', () => {
  for (const tokens of [[{token: {id: 'one'}, secret: 's1'}], [{token: {id: 'a'}, secret: 'x'}, {token: {id: 'b'}, secret: 'y'}]]) {
    const f = load('ja');
    f.c.showEnrolTokenOnce({tokens, secret: tokens.length === 1 ? 's1' : undefined, warning: 'This node does not enrol devices for "t".'});
    assert.match(texts({children: f.modals[0].body}), /この配備は、このテナントの端末の身元をまだ発行していません/);
    const quiet = load('ja');
    quiet.c.showEnrolTokenOnce({tokens, secret: tokens.length === 1 ? 's1' : undefined});
    assert.doesNotMatch(texts({children: quiet.modals[0].body}), /端末の身元をまだ発行していません/);
  }
});

test('refusals to issue are said in the reader\'s words, from the server\'s own sentences', () => {
  // The sentences matched here are the server's; if it rewords them, this fails rather than the screen
  // quietly falling back to a generic line.
  const tokens = go('admin_enrolment_tokens.go');
  assert.match(tokens, /is this deployment's OPERATOR organization/);
  assert.match(tokens, /%d unused tokens are already outstanding and the limit is %d, so only %d more can be issued/);
  assert.match(go('enrolment_lifecycle.go'), /"organization is " \+ strings\.ToLower/);
  assert.match(go('enrolment_lifecycle.go'), /const enrolmentTenantAbsentReason = "organization is not in the registry"/);
  assert.match(tokens, /enrolment token is already revoked/);

  const operator = {status: 409, body: {error: '"tenant_default" is this deployment\'s OPERATOR organization, which administers the others'}};
  assert.equal(said(operator), '自社のテナントには、端末を登録できません。自社の端末は、専用のテナントを作って登録してください。');
  assert.doesNotMatch(said(operator, 'en'), /tenant_default|X-Operate-Tenant/);
  const cap = {status: 409, body: {error: 'too many unused enrolment tokens outstanding for this tenant: 48 unused tokens are already outstanding and the limit is 50, so only 2 more can be issued — revoke or let some expire first'}};
  assert.equal(said(cap), '未使用のトークンがすでに48件あり、上限は50件です。あと2件まで発行できます。使わないトークンを失効させるか、期限が切れてから発行してください。');
  assert.match(said({status: 409, body: {error: 'organization is suspended, so no new device can be approved for it'}}), /停止中/);
  assert.match(said({status: 409, body: {error: 'organization is archived, so no new device can be approved for it'}}), /アーカイブ済み/);
  assert.match(said({status: 404, body: {error: 'organization is not in the registry, so no new device can be approved for it'}}), /登録されていない/);
  assert.equal(said({status: 403, body: {error: 'missing permission admin.enrollment.write'}}), '端末を承認する権限がありません。');
  for (const r of [{status: 409, body: {error: 'something new'}}, {status: 418}, {status: 400, body: {error: 'decode'}}]) {
    assert.doesNotMatch(said(r), /[A-Za-z]/, said(r));
  }
  assert.equal(said({status: 409, body: {error: 'something new'}}, 'en'), 'something new');
});

test('a revocation refused, and one of a token already used, are said in the reader\'s words', () => {
  const {c} = load('ja');
  assert.equal(c.enrolRevokeRefusalText({status: 409, body: {error: 'enrolment token is already revoked'}}), 'このトークンは、すでに失効しています。');
  assert.match(c.enrolRevokeRefusalText({status: 503, body: {error: 'x'}}), /確かめられませんでした/);
  assert.equal(c.enrolSpentTokenNote({token: {used_by: 'win-01'}}),
    'このトークンは、すでに端末「win-01」の登録に使われています。失効させても、その端末のアクセスは止まりません。止めるには、「端末」でその端末をブロックしてください。');
});

test('the used-token note from a revocation reaches the reader in their words', async () => {
  const f = load('ja', {uiConfirm: async () => true,
    apiFetch: async () => ({ok: true, body: {token: {used_by: 'mac-7'}, note: 'this token had already been spent by device mac-7 — revoking it does NOT remove that device\'s access; disable the device in Enrolled Devices instead'}})});
  f.c.renderEnrolTokenList = () => {};
  await f.c.revokeEnrolToken({id: 't'}, node('div'));
  assert.equal(f.toasts[0].kind, 'err');
  assert.match(f.toasts[0].message, /端末「mac-7」の登録に使われています/);
  assert.doesNotMatch(f.toasts[0].message, /Enrolled Devices|NOT/);
});

test('a list that cannot be read says why in words, not as an HTTP status', async () => {
  for (const [status, words] of [[403, /見る権限がありません/], [503, /読み込めませんでした/]]) {
    const f = load('ja', {apiFetch: async (method, path) => path === '/admin/enrolment-tokens' ? {ok: false, status} : {ok: true, body: {}}});
    await f.c.renderEnrolTokenList(node('div'));
    assert.match(f.states.at(-1).message, words);
    assert.doesNotMatch(f.states.at(-1).message, /HTTP/);
  }
});

test('the roles that only read are not offered approve or revoke', async () => {
  const list = {tokens: [{id: 't1', label: 'Laptop', expires_at: '2999-01-01T00:00:00Z'}]};
  for (const [permissions, offered] of [[['admin.enrollment.read'], false], [['admin.enrollment.write'], true], [['*'], true], [null, true]]) {
    const f = load('en', {idpSession: permissions ? {permissions} : null,
      apiFetch: async (method, path) => path === '/admin/enrolment-tokens' ? {ok: true, body: list} : {ok: true, body: {admins: []}}});
    const content = node('div');
    f.c.renderEnrolTokenList = async () => {};
    f.c.renderEnrolmentTokensView(content);
    assert.equal(buttons(content).some(b => b.text === '+ Approve a device'), offered, JSON.stringify(permissions));
    const host = node('div');
    delete f.c.renderEnrolTokenList;
    vm.runInContext(source.slice(source.indexOf('async function renderEnrolTokenList('), source.indexOf('async function openEnrolTokenForm(')), f.c);
    await f.c.renderEnrolTokenList(host);
    assert.equal(buttons(host).some(b => b.text === 'Revoke'), offered, JSON.stringify(permissions));
  }
});

test('the device group is chosen from the groups that exist, and typed only when they cannot be read', async () => {
  const f = load('ja', {apiFetch: async (method, path) => path === '/admin/device-groups'
    ? {ok: true, body: {groups: [{name: '営業'}, {name: 'Kiosk'}, {name: '営業'}, {name: ''}]}} : {ok: true, body: {}}});
  await f.c.openEnrolTokenForm(node('div'));
  assert.equal(f.fields.group.spec.type, 'select');
  assert.equal(JSON.stringify(f.fields.group.spec.options.map(o => o.value)), JSON.stringify(['', '営業', 'Kiosk']));
  assert.equal(f.fields.group.spec.options[0].label, 'グループなし');
  const unread = load('ja', {apiFetch: async () => ({ok: false, status: 503})});
  await unread.c.openEnrolTokenForm(node('div'));
  assert.equal(unread.fields.group.spec.type, undefined);
});

test('a refused issuance in the form says why, in the reader\'s words', async () => {
  const f = load('ja', {apiFetch: async (method, path) => path === '/admin/device-groups' ? {ok: true, body: {groups: []}}
    : {ok: false, status: 409, body: {error: '"tenant_default" is this deployment\'s OPERATOR organization'}}});
  await f.c.openEnrolTokenForm(node('div'));
  await f.modals[0].footer.at(-1).listeners.click();
  assert.equal(f.fields.label.error, '自社のテナントには、端末を登録できません。自社の端末は、専用のテナントを作って登録してください。');
});
