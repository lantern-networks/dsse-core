import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// Found 2026-12-12 writing the help pages: Device configuration showed the tenant's internal id, called the
// steering exclusions "Left uninspected" in English, printed the server's English refusals, offered the make
// button to roles the server refuses, dropped the server's word that this tenant's tokens cannot be used yet, and
// offered an Intel Mac the Apple silicon set even where the browser can say which it is.
const profile = readFileSync(new URL('./agentprofile.js', import.meta.url), 'utf8');
const tokens = readFileSync(new URL('./enrolmenttokens.js', import.meta.url), 'utf8');
const bundle = readFileSync(new URL('./devicebundle.js', import.meta.url), 'utf8');
const go = (name) => readFileSync(new URL('../cmd/dsse-edge/' + name, import.meta.url), 'utf8');

function node(tag, props = {}, children = []) {
  const n = {tag, ...props, style: {}, disabled: false, children: [], listeners: {},
    appendChild(child) { if (child) this.children.push(child); return child; },
    addEventListener(event, fn) { this.listeners[event] = fn; },
    setAttribute(name, value) { this[name] = value; }, remove() {}, click() {}};
  for (const child of [children].flat(Infinity)) if (child) n.children.push(child);
  Object.defineProperty(n, 'innerHTML', {set() { this.children = []; }});
  return n;
}
const texts = (n) => [n && n.text, ...((n && n.children) || []).flatMap(texts)].filter(Boolean).join(' ');
const all = (n) => [n, ...((n && n.children) || []).flatMap(all)].filter(Boolean);

function load(language = 'ja', extra = {}) {
  const fields = {}, toasts = [], modals = [], states = [], calls = [];
  const c = vm.createContext({
    bl: v => v[language], el: node, performance: {now: () => 1}, uiBadge: text => node('span', {text}),
    uiToast: (message, kind) => toasts.push({message, kind}),
    uiState: (host, kind, message) => states.push({kind, message}),
    freshRender: () => () => true,
    uiModal: opts => { const m = {...opts, close() {}}; modals.push(m); return m; },
    uiField: spec => { const f = {spec, el: node('div', {text: spec.label}), value: spec.value || '',
      get() { return this.value; }, set(v) { this.value = v; }, validate: () => true, focus() {}, setError(e) { this.error = e; }};
      fields[spec.name] = f; return f; },
    apiFetch: async (...args) => { calls.push(args); return {ok: true, body: {}}; },
    navigator: {userAgent: 'test'}, operateTenant: '',
    ...extra,
  });
  vm.runInContext('const _PROFILE_PLANE = "control";', c);
  vm.runInContext(tokens, c);
  vm.runInContext(profile.replace('const _PROFILE_PLANE = "control";', ''), c);
  vm.runInContext(bundle, c);
  return {c, fields, toasts, modals, states, calls};
}
const options = {tenant_id: 'tenant_k4x9', transport_endpoints: ['tokyo=https://a.example.test'], transport_endpoints_unreachable: [],
  device_groups: [], bypass_catalog: [{id: 'b1', name: 'apple_push', risk: 'high'}]};

async function form(language, extra = {}) {
  const f = load(language, {apiFetch: async (method, path) => path === '/admin/tenant'
    ? {ok: true, body: {tenant_id: 'tenant_k4x9', display_name: 'Kaede Foods'}} : {ok: true, body: options}, ...extra});
  const host = node('div');
  await f.c.loadAgentProfileForm(host);
  return {...f, host};
}

test('the tenant is shown by name, its id only as a tooltip', async () => {
  const f = await form('ja');
  const preview = all(f.host).find(n => n.class === 'ui-preview');
  assert.equal(preview.text, 'Kaede Foods');
  assert.equal(preview.title, 'tenant_k4x9');
  assert.doesNotMatch(texts(f.host), /tenant_k4x9/);
});

test('the exclusions are called what they are in English as well', async () => {
  const f = await form('en');
  assert.match(texts(f.host), /Excluded from steering/);
  assert.doesNotMatch(texts(f.host), /Left uninspected|not looking/);
});

test('a role that cannot make the configuration is told so instead of being refused', async () => {
  for (const [permissions, may] of [[['admin.steering.read'], false], [['admin.steering.write'], true], [null, true]]) {
    const f = await form('ja', {idpSession: permissions ? {permissions} : null});
    const submit = all(f.host).find(n => n.text === '設定ファイルを作成');
    assert.equal(submit.disabled, !may, JSON.stringify(permissions));
    assert.equal(/設定ファイルを作る権限がありません/.test(texts(f.host)), !may);
  }
});

test('the server\'s refusals to make a configuration are said in the reader\'s words', () => {
  const routes = go('admin_agent_profile_routes.go');
  for (const phrase of ['carries no organization', 'agent-policy signing key', 'not told the address its agents reach it on',
    'is one a device cannot reach', 'not published for this organization', 'catalogue has no entry called']) {
    assert.ok(routes.includes(phrase), phrase);
  }
  assert.ok(go('a_profile_missing_the_organizations_authorities.go').includes('cannot complete a profile for'));
  const {c} = load('ja');
  const said = (status, error) => c.agentProfileRefusalText({status, body: {error}});
  assert.match(said(503, 'this deployment has no agent-policy signing key, so it cannot issue a profile a device would accept — set -agent-policy-signing-key'), /署名する鍵がない/);
  assert.match(said(409, 'this node cannot complete a profile for "tenant_x": it does not hold the device-identity CA'), /このテナントの CA が、まだこのサーバーにそろっていません/);
  assert.match(said(400, 'transport endpoint is not published for this organization'), /このテナントでは使えません/);
  for (const [status, error] of [[403, 'nope'], [500, 'sign the profile: boom'], [409, 'something else']]) {
    assert.doesNotMatch(said(status, error).replace(/CA/g, ''), /[A-Za-z]/, said(status, error));
  }
  assert.equal(load('en').c.agentProfileRefusalText({status: 409, body: {error: 'something else'}}), 'something else');
});

test('choices that cannot be read are said in words', async () => {
  const refused = load('ja', {apiFetch: async () => ({ok: false, status: 403, body: {error: 'missing admin.steering.read'}})});
  await refused.c.loadAgentProfileForm(node('div'));
  assert.equal(refused.states.at(-1).message, 'このテナントの端末の設定を見る権限がありません。');
  const broken = load('ja', {apiFetch: async () => ({ok: true, body: {tenant_id: 'x'}})});
  await broken.c.loadAgentProfileForm(node('div'));
  assert.equal(broken.states.at(-1).message, '端末の設定に使う項目を読み込めませんでした。');
});

async function made(extra = {}, language = 'ja') {
  const f = load(language, extra);
  f.c.showAgentProfileMade({payload_b64: ''}, 'group-a');
  await new Promise(resolve => setImmediate(resolve));
  return {...f, body: {children: f.modals[0].body}};
}

test('the dialog says before any token is made when this tenant\'s tokens cannot be used yet', async () => {
  const warned = await made({apiFetch: async (method, path) => path === '/admin/enrolment-tokens'
    ? {ok: true, body: {tokens: [], tenant_warning: 'This node does not enrol devices for "tenant_x".'}} : {ok: true, body: {}}});
  assert.match(texts(warned.body), /この配備は、このテナントの端末の身元をまだ発行していません/);
  assert.match(texts(warned.body), /「この配備で発行する」を押してください/);
  const fine = await made({apiFetch: async () => ({ok: true, body: {tokens: []}})});
  assert.doesNotMatch(texts(fine.body), /端末の身元をまだ発行していません/);
});

test('the warning that comes back with issued tokens is shown, not dropped', async () => {
  const f = await made({apiFetch: async (method, path) => method === 'POST'
    ? {ok: true, body: {tokens: [{token: {id: 'one'}, secret: 's'}], secret: 's', warning: 'This node does not enrol devices for "t".'}}
    : {ok: true, body: {tokens: []}}});
  f.fields.count.set('1');
  await all(f.body).find(n => n.text === 'トークンを発行').listeners.click();
  assert.match(texts(f.body), /端末の身元をまだ発行していません/);
  assert.match(texts({children: f.modals[1].body}), /端末の身元をまだ発行していません/);
});

test('a refused token issuance is said in the reader\'s words', async () => {
  const f = await made({apiFetch: async (method) => method === 'POST'
    ? {ok: false, status: 409, body: {error: '"tenant_default" is this deployment\'s OPERATOR organization'}} : {ok: true, body: {}}});
  f.fields.count.set('1');
  await all(f.body).find(n => n.text === 'トークンを発行').listeners.click();
  assert.equal(f.toasts.at(-1).message, '自社のテナントには、端末を登録できません。自社の端末は、専用のテナントを作って登録してください。');
});

test('a role that cannot issue tokens is not offered the two acts that mint one', async () => {
  const f = await made({idpSession: {permissions: ['admin.steering.write', 'admin.enrollment.read']}});
  assert.equal(all(f.body).some(n => n.text === 'トークンを発行' || n.text === '端末1台分を一式でダウンロード'), false);
  assert.match(texts(f.body), /トークンを発行する権限がありません/);
  assert.equal(f.calls.some(c => c[1] === '/admin/enrolment-tokens'), false, 'asked about tokens it cannot make');
});

test('the machine kind follows the processor the browser reports, until somebody chooses', async () => {
  const {c} = load('en');
  assert.equal(c.profileRefinedPlatform('darwin/arm64', 'x86'), 'darwin/amd64');
  assert.equal(c.profileRefinedPlatform('darwin/arm64', 'arm'), 'darwin/arm64');
  assert.equal(c.profileRefinedPlatform('windows/amd64', 'arm'), 'windows/arm64');
  assert.equal(c.profileRefinedPlatform('darwin/arm64', ''), 'darwin/arm64');
  const mac = (architecture) => ({userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/141', platform: 'MacIntel',
    userAgentData: {platform: 'macOS', getHighEntropyValues: async () => ({architecture})}});
  const intel = await made({navigator: mac('x86')});
  assert.equal(intel.fields.platform.get(), 'darwin/amd64');
  const silicon = await made({navigator: mac('arm')});
  assert.equal(silicon.fields.platform.get(), 'darwin/arm64');
  // Somebody chose before the browser answered: their choice stands.
  let answer;
  const late = load('en', {navigator: {...mac('x86'), userAgentData: {platform: 'macOS', getHighEntropyValues: () => new Promise(r => { answer = r; })}}});
  late.c.showAgentProfileMade({payload_b64: ''}, '');
  late.fields.platform.set('windows/amd64'); late.fields.platform.el.listeners.change();
  answer({architecture: 'x86'}); await new Promise(resolve => setImmediate(resolve));
  assert.equal(late.fields.platform.get(), 'windows/amd64');
});

test('the one-device bundle says when its token cannot be used yet, and its installer failures in words', async () => {
  const f = load('ja', {baseForPlane: () => '', localStorage: {getItem: () => ''},
    idpSession: null, document: {body: node('body'), createElement: tag => node(tag)},
    URL: {createObjectURL: () => 'blob:x', revokeObjectURL() {}}, setTimeout() {}, TextEncoder, Uint8Array, Blob,
    fetch: async () => ({ok: false, status: 404}),
    apiFetch: async () => ({ok: true, body: {tokens: [{token: {id: 'one'}, secret: 's'}], warning: 'not for this node'}})});
  f.c.profileSigningKeyOf = () => 'key';
  const host = node('div'), button = node('button');
  host.appendChild(button); button.parentNode = host;
  host.querySelector = () => null;
  await f.c.downloadDeviceBundle({payload_b64: ''}, '', 'darwin', 'arm64', button);
  assert.ok(f.toasts.some(t => t.kind === 'warn' && /この一式では端末を登録できません/.test(t.message)), JSON.stringify(f.toasts));
  for (const [status, words] of [[403, 'インストーラーを取得する権限がありません。'], [503, 'インストーラーを取得できませんでした。少し待ってから、もう一度試してください。']]) {
    f.c.fetch = async () => ({ok: false, status});
    await assert.rejects(f.c.dbFetchInstaller('darwin', 'arm64'), e => e.message === words);
  }
  f.toasts.length = 0;
  f.c.fetch = async () => { throw new TypeError('Failed to fetch'); };
  await f.c.downloadDeviceBundle({payload_b64: ''}, '', 'darwin', 'arm64', button);
  assert.equal(f.toasts.at(-1).message, 'インストーラーを取得できませんでした。少し待ってから、もう一度試してください。');
});
