import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';
const source = readFileSync(new URL('./predefined_catalog.js', import.meta.url), 'utf8');
const ok = body => ({ ok: true, status: 200, body });
const entry = () => ({ id: 'service', name: '', vendor: '', category: '', risk: '', description: '', patterns: ['service.example'] });
const envelope = () => ({ type: 'predefined_catalog_feed', version: 'v2', payload: { version: 2, entries: [entry()] }, checksum: 'fixture', signature: 'fixture', signing_key_id: 'fixture', created_at: '', expires_at: '', status: 'active', metadata: null });
const applied = () => ({ catalog_version: 2, entries: [entry()], envelope_version: 'v2', signing_key_id: 'fixture', created_at: '', expires_at: '', applied_at: '2026-09-17T00:00:00Z', envelope: envelope() });
const status = () => ({ source: 'feed', catalog_version: 2, stale: false, current: applied(), history: [applied()] });
const doc = () => ({ source: 'feed', version: 2, entries: [entry()], overrides: [] });
const scoped = (data, scope = 'tenant', tenant_id = 'own') => ok({ data, scope, tenant_id });
function fixture() {
  const requests = [], paints = [], versions = new WeakMap(), confirms = [], toasts = [];
  let allow = true;
  const controls = [{ disabled: false }], textarea = { value: 'draft', disabled: false };
  const node = () => ({ isConnected: true, innerHTML: '', textContent: '', setAttribute() {}, querySelectorAll: () => controls, querySelector: () => textarea });
  const content = node(), container = node(), feed = node(), ver = node(), button = node(), message = node();
  // The browser's own dialogs throw, so a native confirm or alert coming back fails the test that reaches it.
  const native = name => () => { throw new Error('native ' + name + ' dialog used'); };
  const ctx = vm.createContext({ bl: o => o.en, operateTenant: '', window: { confirm: native('confirm'), alert: native('alert') }, confirm: native('confirm'), alert: native('alert'),
    uiConfirm: async o => { confirms.push(o); return allow; }, uiToast: (message, kind) => toasts.push({ message, kind }), freshRender: n => { const i = (versions.get(n) || 0) + 1; versions.set(n, i); return () => versions.get(n) === i; }, apiFetch: async (method, path, body) => {
    requests.push({ method, path, body });
    if (method === 'POST') return scoped({ entry_id: 'service', mode: 'disabled', updated_at: '2026-09-17T00:00:00Z' });
    if (path === '/admin/tenant') return ok({ tenant_id: 'own' });
    return path.includes('/feed') ? scoped(status(), 'deployment') : scoped(doc());
  } });
  vm.runInContext(source, ctx);
  ctx.paintCatalog = (_, __, d) => paints.push(d);
  ctx.paintCatalogFeed = (_, s) => paints.push(s);
  const view = ctx.catalogView(content, container, ver, feed, button, message);
  const write = () => view.write('/admin/predefined-catalog/overrides', { entry_id: 'service', mode: 'disabled' }, 'tenant', x => ctx.catalogOverride(x) && x.entry_id === 'service' && x.mode === 'disabled');
  container._catalogView = feed._catalogView = view;
  return { ctx, view, requests, paints, content, container, feed, button, message, controls, textarea, write, confirms, toasts, cancel() { allow = false; } };
}
for (const [name, mutate] of Object.entries({ missing: () => ({}), null: () => null, legacy: () => doc(), owner: x => ({ ...x, tenant_id: 'other' }), scope: x => ({ ...x, scope: 'deployment' }), version: x => ({ ...x, data: { ...doc(), version: '2' } }), entries: x => ({ ...x, data: { ...doc(), entries: null } }), empty: x => ({ ...x, data: { ...doc(), entries: [] } }), duplicate: x => ({ ...x, data: { ...doc(), entries: [entry(), entry()] } }), overrides: x => ({ ...x, data: { ...doc(), overrides: [{ entry_id: 'service', mode: 'bogus' }] } }) })) {
  test(`catalog ${name} discards old editable content`, async () => { const f = fixture(); await f.view.load(); const normal = f.ctx.apiFetch; f.ctx.apiFetch = (m, p, b) => p.includes('predefined-catalog?') ? ok(mutate(scoped(doc()).body)) : normal(m, p, b); await f.view.load(); assert.match(f.message.textContent, /Could not verify/); assert.equal(f.container.innerHTML, ''); assert.equal(f.controls[0].disabled, true); assert.equal(await f.write(), false); assert.equal(f.requests.filter(r => r.method === 'POST').length, 0); });
}
for (const [name, value] of Object.entries({ missing: {}, legacy: status(), wrongScope: { ...scoped(status(), 'tenant').body }, owner: { ...scoped(status(), 'deployment', 'other').body }, nullHistory: { ...status(), history: null }, stringStale: { ...status(), stale: 'false' }, version: { ...status(), catalog_version: 3 }, mixedEntries: { ...status(), current: { ...applied(), entries: [{ ...entry(), patterns: ['other'] }] } }, missingCurrent: { ...status(), current: null }, missingHistory: { ...status(), history: [] } })) {
  test(`feed ${name} cannot produce editable builtin defaults`, async () => { const f = fixture(), normal = f.ctx.apiFetch; f.ctx.apiFetch = (m, p, b) => p.includes('/feed') ? ok(['missing','legacy','wrongScope','owner'].includes(name) ? value : scoped(value, 'deployment').body) : normal(m, p, b); await f.view.load(); assert.equal(f.paints.length, 0); assert.match(f.message.textContent, /Could not verify/); });
}
test('builtin null history and optional unavailable feed are distinct', async () => {
  for (const unavailable of [false, true]) { const f = fixture(), normal = f.ctx.apiFetch; f.ctx.apiFetch = (m,p,b) => p.includes('/feed') ? unavailable ? {ok:false,status:503} : scoped({source:'builtin',catalog_version:2,stale:false,current:null,history:null},'deployment') : p.includes('predefined-catalog?') ? scoped({...doc(),source:'builtin'}) : normal(m,p,b); await f.view.load(); assert.equal(f.message.textContent, ''); assert.equal(f.controls[0].disabled, false); if (unavailable) assert.match(f.feed.textContent, /unavailable/); }
});
test('signed optional fields materialize correctly and history may repeat versions', () => { const f = fixture(), a = applied(); a.envelope.payload.entries = [{id:'service',patterns:['service.example']}]; assert.equal(f.ctx.catalogApplied(a),true); const s = status(); s.history.push(applied()); assert.equal(f.ctx.catalogFeedStatus(s),true); assert.equal(f.ctx.catalogSameEnvelope({...envelope(),metadata:undefined},envelope()),true); assert.equal(f.ctx.catalogSameEnvelope({...envelope(),signature:'other'},envelope()),false); });
test('unrelated historical override is permitted, duplicate override is not',()=>{const f=fixture(),o={entry_id:'absent',mode:'disabled',updated_at:'2026-09-17T00:00:00Z'};assert.equal(f.ctx.catalogDocument({...doc(),overrides:[o]}),true);assert.equal(f.ctx.catalogDocument({...doc(),overrides:[o,o]}),false)});
test('late read cannot overwrite a newer reload',async()=>{const f=fixture(),normal=f.ctx.apiFetch;let release,first=true;f.ctx.apiFetch=(m,p,b)=>p.includes('/feed')&&first?(first=false,new Promise(r=>release=r)):normal(m,p,b);const pending=f.view.load();await new Promise(setImmediate);await f.view.load();const count=f.paints.length;release(ok({}));await pending;assert.equal(f.paints.length,count);assert.equal(f.message.textContent,'')});
for(const kind of ['selection','replacement','disconnect'])test(`${kind} rejects late reads and sends no stale write`,async()=>{const f=fixture(),normal=f.ctx.apiFetch;let release;f.ctx.apiFetch=(m,p,b)=>p.includes('/feed')?new Promise(r=>release=r):normal(m,p,b);const pending=f.view.load();await new Promise(setImmediate);if(kind==='selection')f.ctx.operateTenant='other';if(kind==='replacement')f.ctx.freshRender(f.content);if(kind==='disconnect')f.content.isConnected=false;release(scoped(status(),'deployment'));await pending;assert.equal(f.paints.length,0);assert.equal(await f.write(),false);assert.equal(f.requests.filter(r=>r.method==='POST').length,0)});
for(const response of [ok({}),ok({tenant_id:'other'}),{ok:false,status:503}])test('unverified preflight sends zero writes',async()=>{const f=fixture();await f.view.load();const normal=f.ctx.apiFetch;f.ctx.apiFetch=(m,p,b)=>p==='/admin/tenant'?response:normal(m,p,b);assert.equal(await f.write(),false);assert.equal(f.requests.filter(r=>r.method==='POST').length,0);assert.equal(f.controls[0].disabled,true)});
for(const response of [ok({}),scoped({entry_id:'other',mode:'disabled',updated_at:'2026-09-17T00:00:00Z'}),scoped({entry_id:'service',mode:'force_inspect',updated_at:'2026-09-17T00:00:00Z'}),scoped({},'tenant','other'),{ok:false,status:500}])test('unconfirmed acknowledgement keeps draft and blocks repeat writes',async()=>{const f=fixture();await f.view.load();const normal=f.ctx.apiFetch;f.ctx.apiFetch=(m,p,b)=>m==='POST'?response:normal(m,p,b);assert.equal(await f.write(),false);assert.match(f.message.textContent,/Could not confirm/);assert.equal(f.textarea.value,'draft');assert.equal(f.controls[0].disabled,true);assert.equal(await f.write(),false)});
test('pending operations suppress duplicate POST and reload; failed transport retains input',async()=>{const f=fixture();await f.view.load();const normal=f.ctx.apiFetch;let reject;f.ctx.apiFetch=(m,p,b)=>m==='POST'?new Promise((_,r)=>reject=r):normal(m,p,b);const first=f.write();await new Promise(setImmediate);assert.equal(f.button.disabled,true);assert.equal(await f.write(),false);const n=f.requests.length;await f.view.load();assert.equal(f.requests.length,n);reject(new Error('private server detail'));assert.equal(await first,false);assert.match(f.message.textContent,/Could not confirm/);assert.doesNotMatch(f.message.textContent,/private/);assert.equal(f.textarea.value,'draft');assert.equal(f.button.disabled,false)});
test('confirmed writes carry context and require a fresh read',async()=>{const f=fixture();await f.view.load();assert.equal(await f.write(),true);assert.match(f.requests.at(-1).path,/\?scoped=1&expected_tenant_id=own$/);assert.equal(f.controls[0].disabled,true);await f.view.load();assert.equal(f.controls[0].disabled,false)});

for (const change of [{created_at: 123}, {expires_at: "invalid"}, {metadata: []}]) test('malformed envelope metadata or timestamps are not valid feed acknowledgements', () => { const f = fixture(); assert.equal(f.ctx.catalogEnvelope({...envelope(), ...change}), false); });

for (const updated_at of [undefined, '']) test('legacy optional override timestamp is readable but not a fresh write acknowledgement', () => { const f = fixture(), o = {entry_id:'service', mode:'disabled', updated_at}; assert.equal(f.ctx.catalogDocument({...doc(), overrides:[o]}), true); assert.equal(f.ctx.catalogOverride(o), false); });
test('malformed optional override timestamp still rejects the complete read', () => { const f = fixture(); for (const updated_at of [null, 'invalid', 123]) assert.equal(f.ctx.catalogDocument({...doc(), overrides:[{entry_id:'service',mode:'disabled',updated_at}]}), false); });

for (const [draft, notice] of [['', /^Paste a signed feed envelope first\.$/], ['draft', /^Not valid JSON\.$/], ['{}', /^A valid signed catalog envelope is required\.$/]]) test(`an unusable feed (${JSON.stringify(draft)}) is reported in an error toast and sends nothing`, async () => {
  const f = fixture(); await f.view.load(); f.textarea.value = draft;
  await f.ctx.applyFeed(f.feed);
  assert.equal(f.toasts.length, 1); assert.match(f.toasts[0].message, notice); assert.equal(f.toasts[0].kind, 'err');
  assert.equal(f.requests.filter(r => r.method === 'POST').length, 0);
});
test('rollback asks in the Console dialog and a cancel sends nothing', async () => {
  for (const allowed of [false, true]) {
    const f = fixture(); await f.view.load(); if (!allowed) f.cancel();
    await f.ctx.rollbackFeed(2, f.feed);
    assert.equal(f.confirms.length, 1); assert.match(f.confirms[0].title, /^Roll back the catalog to v2\?$/);
    assert.deepEqual(f.requests.filter(r => r.method === 'POST').map(r => r.path.split('?')[0]), allowed ? ['/admin/predefined-catalog/feed/rollback'] : []);
  }
});
// Disabling an entry stops excluding it from interception, so an intercepted pinned service may break: it is asked
// first. force_inspect does the same on the server and is asked the same way (the screen no longer offers it).
test('disabling an entry warns in the Console dialog first, as force_inspect does', async () => {
  for (const mode of ['disabled', 'force_inspect']) for (const allowed of [false, true]) {
    const f = fixture(); await f.view.load(); if (!allowed) f.cancel();
    await f.ctx.setCatalogOverride('service', mode, f.container, null);
    assert.equal(f.confirms.length, 1); assert.equal(f.confirms[0].danger, true); assert.match(f.confirms[0].body, /may break/);
    assert.equal(f.requests.filter(r => r.method === 'POST').length, allowed ? 1 : 0);
  }
});

// The signed update is applied and rolled back only by the operator answering for the whole deployment, so the
// operator's navigation reaches the screen there; the per-tenant overrides are not offered from it.
test('the operator reaches the built-in list from the deployment, with the signed update and without per-tenant overrides', () => {
  const app = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  const at = app.indexOf('const OPERATOR_NAV_SECTIONS');
  assert.ok(app.slice(at, app.indexOf('];', at)).includes('"inspection-posture", "predefined-catalog"'));
  const src = readFileSync(new URL('./predefined_catalog.js', import.meta.url), 'utf8');
  for (const [deployment, offered] of [[true, false], [false, true]]) {
    const c = vm.createContext({ bl: x => x.ja, escapeHtml: s => String(s), idpSession: { permissions: ['*'] }, answeringForTheDeployment: () => deployment });
    vm.runInContext(src, c);
    assert.equal(c.catalogFeedWritable(), deployment);
    assert.equal(c.catalogOverridesOffered(), offered);
    const container = { querySelectorAll: () => [], set innerHTML(v) { this.html = v; }, get innerHTML() { return this.html; } };
    c.paintCatalog(container, null, { version: 3, entries: [{ id: 'apple_push', patterns: ['*.push.apple.com'] }], overrides: [{ entry_id: 'apple_push', mode: 'disabled' }] }, false);
    assert.equal(/無効化|既定に戻す|<th>操作<\/th>/.test(container.html), offered, 'per-tenant actions');
    // From the deployment, one tenant's override is not shown as the list's state.
    assert.equal(/傍受しない（既定）/.test(container.html), deployment);
  }
});
