import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// B6 (0.5.2): Certificates listed the CAs registered for a tenant with no way to remove one, and the name a tenant's
// devices dial could be changed only through the API. The routes existed; the screen now offers both, to the roles
// that may act, and says the server's refusals in the reader's words.
const source = readFileSync(new URL('./certs.js', import.meta.url), 'utf8');

function node(tag, props = {}, children = []) {
  const n = {tag, ...props, style: {}, disabled: false, children: [], listeners: {},
    textContent: props.text || '',
    appendChild(child) { if (child) this.children.push(child); return child; },
    addEventListener(event, fn) { this.listeners[event] = fn; }};
  for (const [k, v] of Object.entries(props)) if (k.startsWith('on') && typeof v === 'function') n.listeners[k.slice(2).toLowerCase()] = v;
  for (const child of [children].flat(Infinity)) if (child) n.children.push(child);
  Object.defineProperty(n, 'innerHTML', {set() { this.children = []; }});
  return n;
}
const texts = (n) => [n && (n.text || n.textContent), ...((n && n.children) || []).flatMap(texts)].filter(Boolean).join(' ');
const buttons = (n) => [...(n && n.tag === 'button' ? [n] : []), ...((n && n.children) || []).flatMap(buttons)];
const labels = (n) => buttons(n).map(b => b.text || b.textContent);
const settle = () => new Promise(r => setImmediate(r));

function load({language = 'ja', permissions = null, answer = () => ({ok: true, status: 200, body: {}}), confirm = true} = {}) {
  const toasts = [], calls = [], confirms = [];
  const c = vm.createContext({
    el: node, bl: v => v[language], operateTenant: 'Acme',
    answeringForTheDeployment: () => false,
    idpSession: permissions ? {permissions} : null,
    uiBadge: text => node('span', {text}), uiCertName: s => String(s), uiFingerprint: s => node('span', {text: s}),
    uiWhen: v => String(v), uiListen: v => String(v),
    uiToast: (message, kind) => toasts.push({message, kind}),
    uiConfirm: async (opts) => { confirms.push(opts); return confirm; },
    uiModal: opts => ({...opts, close() {}}),
    uiState: (host, kind, message) => { host.children = [node('div', {text: message})]; },
    freshRender: () => () => true,
    apiFetch: async (method, path, body) => {
      calls.push([method, path, body]);
      if (method === 'GET') return {ok: true, status: 200, body: {has_authority: false, tenant_cas: [], paths: [], refusals: [], anchors: [], items: []}};
      return answer(method, path, body);
    },
    window: {dsseFormatTime: v => String(v)},
  });
  vm.runInContext(source, c);
  return {c, toasts, calls, confirms};
}

const sha = 'ab'.repeat(32);
const registered = JSON.stringify([{tenant_id: 'Acme', ca_count: 2, cas: [
  {tenant_id: 'Acme', common_name: 'Old device CA', sha256: sha, not_after: '2027-01-01T00:00:00Z', days_left: 12},
  {tenant_id: 'Acme', common_name: 'New device CA', sha256: 'cd'.repeat(32), not_after: '2029-01-01T00:00:00Z', days_left: 740},
]}]);

function deviceCard(f) {
  vm.runInContext('_pkiDeviceAuthority = null; _pkiTenantCAs = ' + registered + ';', f.c);
  return f.c.tenantDeviceCAControl(node('div'));
}

test('each registered CA has Remove for a role that may act, and none for a role that only reads', () => {
  const reader = deviceCard(load({permissions: ['admin.certs.read', 'admin.enrollment.read']}));
  assert.deepEqual(labels(reader).filter(l => l === '外す'), []);
  assert.match(texts(reader), /Old device CA/);
  const admin = deviceCard(load({permissions: ['admin.enrollment.write']}));
  assert.deepEqual(labels(admin).filter(l => l === '外す').length, 2);
  assert.deepEqual(labels(deviceCard(load({language: 'en'}))).filter(l => l === 'Remove').length, 2);
});

test('Remove asks first, names the CA, and takes that one CA off the tenant', async () => {
  const f = load({answer: () => ({ok: true, status: 200, body: {tenant_id: 'Acme', withdrawn: sha, durable: true}})});
  const remove = buttons(deviceCard(f)).find(b => b.text === '外す');
  remove.listeners.click();
  await settle(); await settle();
  assert.equal(f.confirms.length, 1);
  assert.equal(f.confirms[0].title, 'この CA を外しますか？');
  assert.equal(f.confirms[0].body, '「Old device CA」が発行した証明書を持つ端末を、このテナントの端末として受け入れなくなります。');
  assert.equal(f.confirms[0].danger, true);
  assert.deepEqual(f.calls.find(c => c[0] === 'DELETE'), ['DELETE', '/admin/tenant-cas/Acme/' + sha, undefined]);
  assert.deepEqual(f.toasts.at(-1), {message: '外しました。この CA が発行した証明書を持つ端末は、受け入れなくなります。各リージョンには、次の更新で反映されます。', kind: 'ok'});

  const declined = load({confirm: false});
  buttons(deviceCard(declined)).find(b => b.text === '外す').listeners.click();
  await settle();
  assert.equal(declined.calls.filter(c => c[0] === 'DELETE').length, 0, 'nothing is sent when the reader cancels');
});

test('a removal the server refuses is said in the reader\'s words, with the devices it names', async () => {
  const cases = [
    [{code: 'device_ca_devices_depend', still_admitted: ['mac-1'], not_seen: ['win-2', 'win-3'], error: 'withdrawal refused: …'},
      '外しませんでした。外すと、以下の端末が、次に接続したときに拒否されるおそれがあります。この CA の証明書で接続している端末：mac-1。まだどの DSSE Edge でも接続が確かめられていない端末：win-2、win-3。先に、これらの端末に別の CA の証明書を持たせてください。'],
    [{code: 'device_ca_only_one'}, '外しませんでした。このテナントの端末を受け入れる CA は、これだけです。外すと、このテナントのすべての端末が拒否されます。'],
    [{code: 'device_ca_managed_by_deployment'}, '外しませんでした。この配備は、まだこの CA でこのテナントの端末証明書を発行しています。先に「このテナントの端末証明書を発行する CA」で入れ替えを完了してください。'],
    [{code: 'device_ca_state_unreadable'}, '外しませんでした。この CA を使っている端末があるかどうかを読み込めませんでした。少し待ってから、もう一度試してください。'],
  ];
  for (const [body, want] of cases) {
    const f = load({answer: () => ({ok: false, status: 409, body})});
    buttons(deviceCard(f)).find(b => b.text === '外す').listeners.click();
    await settle(); await settle();
    assert.equal(f.toasts.at(-1).message, want);
    assert.equal(f.toasts.at(-1).kind, 'err');
  }
  const en = load({language: 'en', answer: () => ({ok: false, status: 409, body: {code: 'device_ca_devices_depend', still_admitted: ['mac-1'], not_seen: []}})});
  buttons(deviceCard(en)).find(b => b.text === 'Remove').listeners.click();
  await settle(); await settle();
  assert.equal(en.toasts.at(-1).message, 'Not removed: the devices below may be refused at their next connection. Still connecting with a certificate from this CA: mac-1. Give these devices a certificate from another CA first.');
});

function nameCard(f, state) {
  vm.runInContext('_pkiTransportAuthority = ' + JSON.stringify(state) + '; _pkiNameRename = {};', f.c);
  return f.c.tenantNameControl(node('div'));
}

test('Change the name is offered while the name in use is not the one made from the tenant ID', () => {
  const differs = {has_authority: true, server_name: 'northwind.dsse.invalid', derived_server_name: 'k7q2.dsse.invalid', renaming: false};
  assert.deepEqual(labels(nameCard(load({permissions: ['admin.enrollment.write']}), differs)), ['名前を変更']);
  assert.deepEqual(labels(nameCard(load({language: 'en'}), differs)), ['Change the name']);
  assert.deepEqual(labels(nameCard(load({permissions: ['admin.certs.read']}), differs)), [], 'a role that only reads');
  assert.deepEqual(labels(nameCard(load(), {...differs, server_name: 'k7q2.dsse.invalid'})), [], 'already on that name');
  assert.deepEqual(labels(nameCard(load(), {...differs, derived_server_name: ''})), [], 'no name can be made');
  assert.ok(!labels(nameCard(load(), {...differs, renaming: true})).includes('名前を変更'), 'not while a change is under way');
});

test('Change the name asks first, says where devices go, and starts the change', async () => {
  const f = load({answer: () => ({ok: true, status: 200, body: {server_name: 'k7q2.dsse.invalid', previous_server_name: 'northwind.dsse.invalid'}})});
  const card = nameCard(f, {has_authority: true, server_name: 'northwind.dsse.invalid', derived_server_name: 'k7q2.dsse.invalid', renaming: false});
  buttons(card).find(b => b.text === '名前を変更').listeners.click();
  await settle(); await settle();
  assert.equal(f.confirms[0].title, 'このテナントの端末が接続に使う名前を変えますか？');
  assert.equal(f.confirms[0].body, '端末が接続に使う名前を「k7q2.dsse.invalid」に変えます。この名前はテナントの ID から作られ、テナントの名前を含みません。' +
    '端末が移るまでは、どちらの名前でも接続できます。すべての端末が新しい名前で接続したら、「変更を完了」で古い名前を使えなくします。');
  assert.equal(JSON.stringify(f.calls.find(c => c[0] === 'POST')), JSON.stringify(['POST', '/admin/tenant-transport-authority/rename', {}]));
  assert.deepEqual(f.toasts.at(-1), {message: '変更を始めました。端末は、次に設定を受け取ったときに新しい名前へ移ります。', kind: 'ok'});
});
