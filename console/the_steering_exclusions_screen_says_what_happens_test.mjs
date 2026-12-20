import {readFileSync} from 'node:fs';
import {webcrypto} from 'node:crypto';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// Defects found writing the Steering Exclusions help: a refusal read as "may already be saved", buttons a
// read-only role is always refused, a device ID typed freely and saved for no device, raw platform names and HTTP
// statuses on the Japanese screen, and a Mac's "signing-id:" rule shown as not applied.
const source = readFileSync(new URL('./steerexcl.js', import.meta.url), 'utf8');
const ok = body => ({ok: true, status: 200, body});
const tick = () => new Promise(r => setImmediate(r));

function fixture({lang = 'en', session = null, reply = () => ok({})} = {}) {
  const nodes = [], requests = [], fields = {}, toasts = [];
  const el = (tag, props = {}, children = []) => {
    const n = {tag, style: {}, ...props, children: [], isConnected: true, handlers: {},
      appendChild(x) { if (x) this.children.push(x); }, remove() { this.isConnected = false; },
      setAttribute(k, v) { this[k] = v; }, addEventListener(k, v) { this.handlers[k] = v; }, querySelectorAll() { return []; }};
    Object.defineProperty(n, 'innerHTML', {set() { this.children = []; }});
    for (const c of Array.isArray(children) ? children : [children]) if (c) n.children.push(c);
    nodes.push(n);
    return n;
  };
  const uiField = spec => {
    const input = el(spec.type === 'select' ? 'select' : 'input', {value: spec.value ?? ''});
    const wrap = el('div', {class: 'ui-field', name: spec.name}, [input]);
    wrap.querySelector = () => input;
    return fields[spec.name] = {el: wrap, input, get: () => String(input.value).trim(), set: v => { input.value = v; },
      setError: m => { wrap.error = m; }};
  };
  const c = vm.createContext({
    el, uiField, crypto: webcrypto, bl: x => x[lang], operateTenant: '', idpSession: session,
    uiToast: (message, kind) => toasts.push({message, kind}),
    uiBadge: (text, kind) => el('span', {text, kind}),
    uiTabs: () => el('div'),
    uiState: (n, state, message, action) => { n.innerHTML = ''; n.appendChild(el('div', {state, text: message, action})); },
    freshRender: () => () => true,
    deviceKey: v => String(v ?? '').trim().toLowerCase(),
    document: {body: el('body'), addEventListener() {}, removeEventListener() {}, createTextNode: t => el('#text', {text: t})},
    MutationObserver: class { observe() {} disconnect() {} },
    window: {dsseFormatTime: d => String(d)},
    apiFetch: async (m, p, b, plane) => { requests.push({m, p, b, plane}); if (p === '/admin/tenant') return ok({tenant_id: 'own'}); return reply(m, p, b, plane); },
  });
  vm.runInContext(source, c);
  const text = n => [n.text || '', n.textContent || '', ...(n.children || []).map(text)].join(' ');
  return {c, nodes, requests, fields, toasts, text, el,
    button: label => nodes.filter(n => n.tag === 'button' && n.text === label).at(-1),
    notice: () => nodes.filter(n => n.role === 'alert').at(-1),
    posts: () => requests.filter(r => r.m === 'POST')};
}
const rule = (extra = {}) => ({id: 'sx_1', tenant_id: 'own', scope_type: 'tenant', scope_id: '', excluded_app_signing_ids: ['com.example.app'], note: '', status: 'active', ...extra});

test('a refused save says why and that nothing was saved, not that it may already be saved', async () => {
  for (const lang of ['en', 'ja']) {
    const f = fixture({lang, reply: m => m === 'POST' ? {ok: false, status: 403, body: {error: 'admin permission admin.steering.write is required'}} : ok({})});
    f.c.renderSteerExclAuthored = () => {};
    f.c.openSteerExclForm(f.el('div'), rule());
    await tick();
    await f.button(lang === 'ja' ? '保存' : 'Save changes').handlers.click();
    const said = f.notice().textContent;
    if (lang === 'ja') {
      assert.equal(said, 'この操作をする権限がありません。何も変更していません。');
    } else {
      assert.match(said, /admin permission admin\.steering\.write is required Nothing was changed\./);
      assert.doesNotMatch(said, /may already be saved/);
    }
    assert.equal(f.toasts.length, 0);
  }
});

test('a refused delete says the exclusion was not found, and an unconfirmed one keeps no bare status in Japanese', async () => {
  const f = fixture({lang: 'ja', reply: m => m === 'DELETE' ? {ok: false, status: 404, body: {error: 'steer exclusion sx_1 is absent'}} : ok({})});
  f.c.deleteSteerExcl(rule(), f.el('div'));
  await tick();
  await f.button('削除').handlers.click();
  assert.equal(f.notice().textContent, 'この除外は見つかりませんでした。すでに削除されている可能性があります。何も変更していません。');
  const g = fixture({lang: 'ja', reply: m => m === 'DELETE' ? {ok: false, status: 500, body: {}} : ok({})});
  g.c.deleteSteerExcl(rule(), g.el('div'));
  await tick();
  await g.button('削除').handlers.click();
  assert.match(g.notice().textContent, /反映されたかどうか、確かめられませんでした/);
  assert.doesNotMatch(g.notice().textContent, /HTTP/);
});

test('read-only roles see no Add, Edit or Delete; administrators and operators in a tenant do', async () => {
  const feed = ok({schema_version: 'admin_steer_exclusions.v1', tenant_id: 'own', steer_exclusions: [rule()]});
  const reply = (m, p) => p.startsWith('/admin/steer-exclusions/observed') ? ok({tenant_id: 'own', total_estimate: 0, next_cursor: '', observed: []}) : feed;
  for (const [who, session, operate, shown] of [
    ['analyst', {roles: ['analyst'], permissions: ['admin.steering.read']}, '', false],
    ['admin', {roles: ['admin'], permissions: ['admin.steering.read', 'admin.steering.write']}, '', true],
    ['operator', {roles: ['super_admin'], permissions: ['admin.tenant.admin']}, 'own', true],
    ['API token', null, '', true],
  ]) {
    const f = fixture({session, reply});
    f.c.operateTenant = operate;
    const host = f.el('div');
    f.c.renderSteerExclAuthored(host);
    await tick(); await tick();
    const labels = f.nodes.filter(n => n.tag === 'button').map(n => n.text);
    for (const label of ['+ Add exclusion', 'Edit', 'Delete']) assert.equal(labels.includes(label), shown, who + ': ' + label);
    assert.equal(f.nodes.some(n => n.tag === 'th' && n.text === 'Actions'), shown, who);
  }
});

test('a device scope names a device of this tenant; an ID that is none of them is not saved', async () => {
  const inventory = ok({schema_version: 'admin_enrolled_inventory.v1', tenant_id: 'own', devices: [{identity: 'LabMac-mini', enabled: true}]});
  const f = fixture({lang: 'ja', reply: (m, p, b) => m === 'GET' && p.startsWith('/admin/enrolled-devices') ? inventory : m === 'POST' ? ok({...b, status: 'active'}) : ok({})});
  f.c.renderSteerExclAuthored = () => {};
  f.c.openSteerExclForm(f.el('div'));
  await tick();
  const read = f.requests.find(r => r.p.startsWith('/admin/enrolled-devices'));
  assert.equal(read.plane, 'control');
  assert.ok(f.nodes.some(n => n.tag === 'datalist' && n.children.some(o => o.value === 'LabMac-mini')), 'the devices are offered');
  f.fields.ids.input.value = 'com.example.app';
  f.fields.scope_id.input.value = 'labmac-typo';
  await f.button('追加').handlers.click();
  assert.equal(f.posts().length, 0);
  assert.equal(f.fields.scope_id.el.error, 'この ID の端末はこのテナントにないため、保存していません。「端末」に表示されているとおりの ID を入力してください。');
  f.fields.scope_id.input.value = 'labmac-mini';
  await f.button('追加').handlers.click();
  assert.equal(f.posts().length, 1, 'the same device in another case is the same device');
  // When the devices cannot be read the server decides, as before.
  const g = fixture({reply: (m, p, b) => m === 'GET' ? {ok: false, status: 503} : ok({...b, status: 'active'})});
  g.c.renderSteerExclAuthored = () => {};
  g.c.openSteerExclForm(g.el('div'));
  await tick();
  g.fields.ids.input.value = 'com.example.app';
  g.fields.scope_id.input.value = 'anything';
  await g.button('Add exclusion').handlers.click();
  assert.equal(g.posts().length, 1);
});

test('a Mac that reports a signing-id rule as its bare identifier applies the rule', () => {
  const f = fixture();
  const mac = {device_identity: 'mac-1', platform: 'macos', admin_app_signing_ids: [], unmanaged_app_signing_ids: ['com.example.app'], effective_app_signing_ids: ['com.example.app']};
  const cell = f.c.steerExclAppliedCell(rule({excluded_app_signing_ids: ['signing-id:com.example.app']}), [mac]);
  assert.equal(cell.children[0].text, '1/1');
  assert.equal(cell.children.length, 1, 'no "not applied" note');
  // On Windows the prefix is a form the OS does not use, and the bare value is a path: not the same thing.
  const win = {device_identity: 'win-1', platform: 'windows', admin_app_signing_ids: [], effective_app_signing_ids: ['com.example.app']};
  const other = f.c.steerExclAppliedCell(rule({excluded_app_signing_ids: ['signing-id:com.example.app']}), [win]);
  assert.equal(other.children[0].text, '0/1');
});

test('operating systems are named as their makers write them, and read failures are said in words', async () => {
  assert.equal(fixture().c.steerExclPlatformName('macos'), 'macOS');
  assert.equal(fixture().c.steerExclPlatformName('windows'), 'Windows');
  const f = fixture({lang: 'ja', reply: () => ok({observed: [{device_identity: 'mac-1', device_group: '', platform: 'macos', effective_app_signing_ids: []}], total_estimate: 1, next_cursor: ''})});
  const pane = f.el('div');
  f.c.renderSteerExclDevices(pane, f.el('div'));
  await tick();
  assert.ok(f.nodes.some(n => n.tag === 'span' && n.text === 'macOS'));
  assert.ok(!f.nodes.some(n => n.tag === 'span' && n.text === 'macos'));
  const g = fixture({lang: 'ja', reply: () => ({ok: false, status: 403, body: {}})});
  const host = g.el('div');
  await g.c.renderSteerExclList(host);
  assert.match(g.text(host), /ステアリングの除外を見る権限がありません。/);
  assert.doesNotMatch(g.text(host), /HTTP|Error/);
});

test('English wording: a tenant, and exclusions rather than exceptions', () => {
  assert.doesNotMatch(source, /an tenant/);
  assert.doesNotMatch(source, /Exception (saved|added|deleted)/);
  assert.doesNotMatch(source, /exclusion set the Edge would serve/);
});
