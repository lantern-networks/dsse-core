import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';
const source = readFileSync(new URL('./certs.js', import.meta.url), 'utf8');
function fixture(authority, language = 'en') {
  const calls = [], notices = [], fields = [], modals = [];
  function el(tag, attrs = {}, children = []) {
    const node = {tag, ...attrs, style: {}, children: [], listeners: {}, disabled: false,
      textContent: attrs.text || '',
      appendChild(child) { if (child) this.children.push(child); return child; },
      addEventListener(name, handler) { this.listeners[name] = handler; }};
    for (const child of [children].flat(Infinity)) node.appendChild(child);
    return node;
  }
  const c = vm.createContext({el, bl: value => value[language], operateTenant: '', uiWhen: v => String(v),
    uiField: opts => {const f = {el: el('textarea'), get: () => 'synthetic-' + opts.name, setError(message) {f.error = message;}}; fields.push(f); return f;},
    uiModal: opts => {const m = {...opts, closed: false, close() {this.closed = true;}}; modals.push(m); return m;},
    uiToast: (message, kind) => notices.push({message, kind}),
    apiFetch: async (...args) => {calls.push(args); return {ok: true, body: {staged: true}};},
  });
  vm.runInContext(source, c);
  c.pkiDeploymentAct = () => false;
  c.originalLoadCertMap = c.loadCertMap;
  c.loadCertMap = () => {};
  vm.runInContext('_pkiTenantInterception = ' + JSON.stringify(authority) + ';', c);
  const card = c.tenantInterceptionCAControl(el('div'));
  const buttons = node => [...(node.tag === 'button' ? [node] : []), ...(node.children || []).flatMap(buttons)];
  return {c, calls, notices, fields, modals, card, buttons: buttons(card)};
}
for (const language of ['en', 'ja']) {
  test(`existing authority offers staged replacement even when an Edge cannot answer (${language})`, async () => {
    const f = fixture({has_authority: true, staged: false}, language);
    const b = f.buttons.find(b => b.textContent === (language === 'en' ? 'Stage a replacement CA' : '次の CA を登録'));
    assert.ok(b); assert.notEqual(b.style.display, 'none'); assert.equal(b.disabled, false);
    b.listeners.click(); const m = f.modals[0];
    await m.footer.at(-1).listeners.click();
    assert.equal(f.calls.length, 1); assert.equal(f.calls[0][1], '/admin/tenant-interception-authority');
    assert.equal(Object.hasOwn(f.calls[0][2], 'tenant_id'), false);
    assert.equal(m.closed, true); assert.match(f.notices[0].message, language === 'en' ? /current authority remains in use/ : /いまの CA を引き続き使います/);
  });
}
test('an authority already awaiting adoption cannot stage a second replacement', () => {
  const f = fixture({has_authority: true, staged: true});
  assert.equal(f.buttons.length, 2); assert.ok(f.buttons.every(b => b.disabled === true));
});
for (const language of ['en', 'ja']) {
  test(`an existing authority can have this deployment make the next one, staged, after a confirmation (${language})`, async () => {
    const f = fixture({has_authority: true, staged: false}, language);
    const b = f.buttons.find(b => b.textContent === (language === 'en' ? 'Let this deployment make the next one' : 'この配備で次の CA を作る'));
    assert.ok(b); assert.equal(b.disabled, false);
    let asked = 0, answer = false;
    f.c.uiConfirm = async () => { asked++; return answer; };
    await b.listeners.click();
    assert.equal(asked, 1); assert.equal(f.calls.length, 0, 'declining the confirmation sends nothing');
    answer = true; await b.listeners.click();
    assert.equal(f.calls.length, 1); assert.equal(f.calls[0][1], '/admin/tenant-interception-authority');
    assert.equal(f.calls[0][2].make_next, true); assert.equal(Object.hasOwn(f.calls[0][2], 'tenant_id'), false);
    assert.match(f.notices[0].message, language === 'en' ? /current one remains in use/ : /いまの CA を引き続き使います/);
  });
}
test('a staged authority hands over the new root where it says devices are waited for', () => {
  const f = fixture({has_authority: true, staged: true});
  const downloads = [];
  f.c.uiBadge = text => ({tag: 'span', text, children: []});
  f.c.pkiDownloadPEM = item => downloads.push(['pem', item]);
  f.c.pkiDownloadMobileconfig = item => downloads.push(['profile', item]);
  const state = {has_authority: true, staged: true, root: {subject: 'CN=Old'},
    incoming_root: {subject: 'CN=New', sha256: 'abc123'}, incoming_root_pem: 'PEM-OF-THE-NEW-ROOT'};
  vm.runInContext('_pkiInterceptionAuthority = ' + JSON.stringify(state) + '; _pkiInterceptionRotation = {may_promote: false, never_reported: ["dev-1"]};', f.c);
  const card = f.c.tenantInterceptionControl({});
  const all = node => [...(node.tag === 'button' ? [node] : []), ...(node.children || []).flatMap(all)];
  const texts = node => [node.text, node.textContent, ...(node.children || []).flatMap(texts)].filter(Boolean).join(' ');
  const buttons = all(card);
  const get = buttons.find(b => b.textContent === 'Download the new root');
  assert.ok(get, 'the staged card does not offer the root devices are waited for');
  get.listeners.click();
  buttons.find(b => b.textContent === 'As a profile for Macs').listeners.click();
  assert.deepEqual(downloads.map(d => [d[0], d[1].pem]), [['pem', 'PEM-OF-THE-NEW-ROOT'], ['profile', 'PEM-OF-THE-NEW-ROOT']]);
  assert.match(texts(card), /device configuration made now still carries the root in use/);
  assert.equal(buttons.some(b => b.textContent === 'Switch to the new one'), false, 'offered the switch before devices hold the root');
  // Nothing staged: nothing to download.
  vm.runInContext('_pkiInterceptionAuthority = {"has_authority": true, "staged": false, "root": {"subject": "CN=Old"}};', f.c);
  assert.equal(all(f.c.tenantInterceptionControl({})).some(b => b.textContent === 'Download the new root'), false);
});
test('an idle authority says whether this deployment renews its issuing CA, and when', () => {
  const f = fixture({has_authority: true, staged: false});
  f.c.uiWhen = v => 'WHEN(' + v + ')';
  const texts = node => [node.text, node.textContent, ...(node.children || []).flatMap(texts)].filter(Boolean).join(' ');
  vm.runInContext('_pkiInterceptionAuthority = {"has_authority": true, "staged": false, "root": {"subject": "CN=Kept"}, ' +
    '"issuing_renewed_by_deployment": true, "issuing_renews_on": "2027-12-06T00:00:00Z"};', f.c);
  const kept = texts(f.c.tenantInterceptionControl({}));
  assert.match(kept, /renews the issuing CA under this root on WHEN\(2027-12-06T00:00:00Z\)/);
  assert.match(kept, /Devices keep this root/);
  assert.doesNotMatch(kept, /replace the root/);
  vm.runInContext('_pkiInterceptionAuthority = {"has_authority": true, "staged": false, "root": {"subject": "CN=Old"}, ' +
    '"issuing_renewed_by_deployment": false};', f.c);
  const notKept = texts(f.c.tenantInterceptionControl({}));
  assert.match(notKept, /Before the issuing CA ends, replace the root/);
  assert.doesNotMatch(notKept, /renews the issuing CA/);
});
test('the profile for each root has its own identifier, and the same root the same one', async () => {
  const f = fixture({has_authority: true, staged: false});
  const made = [];
  f.c.Blob = function (parts) { this.text = parts.join(''); };
  f.c.URL = {createObjectURL: blob => { made.push(blob.text); return 'blob:x'; }, revokeObjectURL() {}};
  f.c.crypto = {randomUUID: () => '00000000-0000-4000-8000-000000000000'};
  const links = [];
  f.c.document = {createElement: () => { const a = {click() {}}; links.push(a); return a; }};
  f.c.shortSubject = s => s;
  const pem = body => '-----BEGIN CERTIFICATE-----\n' + body + '\n-----END CERTIFICATE-----\n';
  const identifiers = xml => [...xml.matchAll(/<key>PayloadIdentifier<\/key><string>([^<]+)<\/string>/g)].map(m => m[1]);
  f.c.pkiDownloadMobileconfig({pem: pem('AAAA'), subject: 'CN=In use', sha256: 'aa11'.repeat(16)});
  f.c.pkiDownloadMobileconfig({pem: pem('BBBB'), subject: 'CN=Next', sha256: 'bb22'.repeat(16)});
  f.c.pkiDownloadMobileconfig({pem: pem('AAAA'), subject: 'CN=In use', sha256: 'aa11'.repeat(16)});
  f.c.pkiDownloadMobileconfig({pem: pem('CCCC'), subject: 'CN=No fingerprint given'});
  f.c.pkiDownloadMobileconfig({pem: pem('DDDD'), subject: 'CN=Another without'});
  const [inUse, next, again, bare, bare2] = made.map(identifiers);
  assert.equal(inUse.length, 2);
  assert.ok(inUse.every(id => id.includes('aa11aa11aa11aa11')), 'the identifier does not name the root: ' + inUse);
  assert.notDeepEqual(inUse, next, 'the next root\'s profile would replace the one in use');
  assert.deepEqual(inUse, again, 'the same root downloaded twice is two different profiles');
  assert.notDeepEqual(bare, bare2, 'two roots without a fingerprint share an identifier');
  assert.notEqual(links[0].download, links[1].download);
  // For the whole Mac: a profile opened by hand otherwise installs for one user, where the agent (root) never
  // sees the root (2026-12-05 lab), and the rotation waits for that Mac for ever.
  for (const xml of made) {
    assert.match(xml, /<key>PayloadScope<\/key><string>System<\/string>\n  <key>PayloadType<\/key><string>Configuration<\/string>/,
      'the profile does not install for the whole Mac');
  }
});
test('an organization with no authority is not offered a next one', () => {
  const f = fixture({has_authority: false, staged: false});
  assert.equal(f.buttons.some(b => b.textContent === 'Let this deployment make the next one'), false);
  assert.ok(f.buttons.some(b => b.textContent === 'Let this deployment make one'));
});
test('unknown authority is not treated as a new tenant eligible for import', () => {
  const f = fixture(null); assert.equal(f.buttons.length, 1); assert.equal(f.buttons[0].disabled, true);
});
test('first import distinguishes saving from deployment propagation', async () => {
  const f = fixture({has_authority: false, staged: false});
  f.c.apiFetch = async () => ({ok: true, body: {staged: false}});
  f.buttons.find(b => b.textContent === "Load this tenant's interception CA").listeners.click();
  await f.modals[0].footer.at(-1).listeners.click();
  assert.match(f.notices[0].message, /Each Edge applies it on its next refresh/);
});
test('failed replacement stays open for retry and does not announce a switch', async () => {
  const f = fixture({has_authority: true, staged: false});
  f.c.apiFetch = async () => ({ok: false, status: 400, body: {error: 'Save refused'}});
  f.buttons.find(b => b.textContent === 'Stage a replacement CA').listeners.click(); const m = f.modals[0]; await m.footer.at(-1).listeners.click();
  assert.equal(m.closed, false); assert.equal(m.footer.at(-1).disabled, false);
  assert.deepEqual(f.notices, [{message: 'Save refused', kind: 'err'}]);
});

test('history failure stays unavailable and Retry can recover to a verified empty history',async()=>{
 const f=fixture(null),states=[];let unavailable=true;
 f.c.uiState=(host,kind,message,action)=>{host.children=[];states.push({kind,message,action})};
 f.c.apiFetch=async()=>unavailable?{ok:false,status:503,body:{error:'private detail'}}:{ok:true,status:200,body:{versions:[]}};
 await f.c.showCertHistory({label:{en:'Node'},plane:'control'},'node',{});
 assert.equal(states.at(-1).kind,'error');assert.match(states.at(-1).message,/could not be read/);assert.doesNotMatch(states.at(-1).message,/private detail/);
 unavailable=false;await states.at(-1).action.onClick();const host=f.modals[0].body[0];assert.ok(host.children.some(n=>String(n.text).includes('No previous versions')));
});

const dependencies = ['/admin/tenant-cas','/admin/pki/operations','/admin/pki/paths','/admin/pki/trust-refusals','/admin/transport-trust-anchors','/admin/interception-intermediate','/admin/tenant-device-authority?readiness=1','/admin/tenant-transport-authority','/admin/tenant-interception-authority','/admin/transport-name-rename','/admin/interception-authority-rotation'];
const certificate = {id:'synthetic-node', role:'node', subject:'CN=fixture.example', not_after:'2027-01-01T00:00:00Z', sha256:'synthetic-fingerprint', active:true};
const textOf = node => [node.textContent || '', ...(node.children || []).map(textOf)].join(' ');
const buttonsOf = node => [...(node.tag === 'button' ? [node] : []), ...(node.children || []).flatMap(buttonsOf)];
function inventoryFixture(language='en') {
  const f=fixture(null,language); f.host=f.c.el('div'); f.states=[];
  Object.defineProperty(f.host,'innerHTML',{set(){this.children=[]}});
  f.c.freshRender=()=>()=>f.shown!==false;
  f.timers=[];f.c.setTimeout=(run,ms)=>f.timers.push({run,ms});
  f.c.uiState=(h,kind,message,action)=>{h.innerHTML='';f.states.push({kind,message,action})};
  f.c.loadCertMap=f.c.originalLoadCertMap;
  f.c.apiFetch=async(method,path,body,plane)=>{
    f.calls.push({method,path,plane});
    if(path===f.failedPath)return {ok:false,status:f.status || 403,body:{error:'internal detail'}};
    if(path==='/admin/pki/certificates') {
      if(plane===f.failedPlane)return {ok:false,status:403};
      return {ok:true,body:f.inventory || {items:[certificate],measured_on:plane || 'edge'}};
    }
    return {ok:true,body:{has_authority:false,tenant_cas:[],paths:[],refusals:[],anchors:[]}};
  };
  f.failedPlane='neither'; return f;
}
for(const path of dependencies)for(const status of [403,503])test(`inventory remains readable when ${path} returns ${status}`,async()=>{
  const f=inventoryFixture();f.failedPath=path;f.status=status;
  await f.c.loadCertMap(f.host);
  assert.match(textOf(f.host),/fixture.example/);assert.match(textOf(f.host),/2027-01-01/);
  assert.match(textOf(f.host),/synthetic-fingerprint/);assert.match(textOf(f.host),/Changes are unavailable/);
  assert.doesNotMatch(textOf(f.host),/internal detail/);
  assert.deepEqual(buttonsOf(f.host).map(b=>b.textContent),['Retry']);
  assert.ok(f.calls.every(c=>c.method==='GET'));
});
test('a screen opened before the deployment is ready reads again by itself, without a flicker',async()=>{
 const f=inventoryFixture();f.failedPath='/admin/transport-trust-anchors';f.status=503;
 await f.c.loadCertMap(f.host);
 assert.match(textOf(f.host),/not ready yet/);assert.equal(f.timers.length,1);
 f.failedPath=null;f.inventory={items:[]};
 await f.timers.shift().run();await new Promise(setImmediate);
 assert.doesNotMatch(textOf(f.host),/not ready yet|Changes are unavailable/);assert.equal(f.timers.length,0);
 assert.equal(f.states.filter(s=>s.kind==='loading').length,1);
});
test('reading again ends, and then says it could not be read',async()=>{
 const f=inventoryFixture('ja');f.failedPath='/admin/transport-trust-anchors';f.status=503;
 await f.c.loadCertMap(f.host);
 let n=0;for(;f.timers.length&&n<50;n++){await f.timers.shift().run();await new Promise(setImmediate);}
 assert.equal(n,10);assert.match(textOf(f.host),/読み込めませんでした/);assert.doesNotMatch(textOf(f.host),/準備中/);
});
test('a refusal is not waited for, and a screen that was left is not read again',async()=>{
 const f=inventoryFixture();f.failedPath='/admin/transport-trust-anchors';f.status=403;
 await f.c.loadCertMap(f.host);assert.equal(f.timers.length,0);
 f.status=503;await f.c.loadCertMap(f.host);const calls=f.calls.length;f.shown=false;
 await f.timers.shift().run();assert.equal(f.calls.length,calls);
});
test('partial inventory distinguishes an unreadable node from an empty node (Japanese)',async()=>{
  const f=inventoryFixture('ja');f.failedPath=dependencies[0];f.failedPlane='control';f.inventory={items:[]};
  await f.c.loadCertMap(f.host);
  assert.match(textOf(f.host),/一覧は空/);assert.match(textOf(f.host),/状態は分かりません/);
  assert.equal(buttonsOf(f.host)[0].textContent,'再試行');
});
test('same responding node is shown only once',async()=>{
 const f=inventoryFixture();f.failedPath=dependencies[0];f.inventory={items:[certificate],measured_on:'same-node'};
 await f.c.loadCertMap(f.host);assert.equal(textOf(f.host).split('fixture.example').length-1,1);
});
test('retry recovers the full map after missing information becomes readable',async()=>{
 const f=inventoryFixture();f.failedPath=dependencies[0];
 await f.c.loadCertMap(f.host);const retry=buttonsOf(f.host)[0];
 f.failedPath=null;f.inventory={items:[]};f.c.pkiDeploymentAct=()=>true;
 await retry.onClick();assert.doesNotMatch(textOf(f.host),/Changes are unavailable|synthetic-fingerprint/);
 assert.equal(f.states.at(-1).kind,'loading');assert.equal(buttonsOf(f.host).length,0);
});
test('missing or malformed certificate lists are never accepted as empty inventory',async()=>{
 for(const body of [{},{items:{}},{items:[null]}]) {
  const f=inventoryFixture();f.inventory=body;
  await f.c.loadCertMap(f.host);assert.equal(f.states.at(-1).kind,'error');
  assert.match(f.states.at(-1).message,/Invalid certificate list/);
 }
});
test('certificate read denial does not assert that delegation is the only cause',async()=>{
 const f=inventoryFixture();f.failedPath='/admin/pki/certificates';
 await f.c.loadCertMap(f.host);assert.equal(f.states.at(-1).kind,'error');
 assert.match(f.states.at(-1).message,/read permissions/);
});
