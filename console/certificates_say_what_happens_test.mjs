import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// Found 2026-12-12 writing the help pages: Certificates named its servers "region-a/node-a (control plane)" on the
// Japanese screen, offered a tenant roll back, vouching and "stop tracking" that the server refuses, offered the
// roles that only read every act on a tenant's authorities, showed the operator a card about "this tenant",
// promised a rename it has no control for, said a signer "can be retired" with no way to retire it, and printed
// the next step of a rotation in the server's English.
const source = readFileSync(new URL('./certs.js', import.meta.url), 'utf8');
const go = (name) => readFileSync(new URL('../cmd/dsse-edge/' + name, import.meta.url), 'utf8');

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

function load({language = 'ja', deployment = false, permissions = null, api} = {}) {
  const toasts = [], modals = [];
  const c = vm.createContext({
    el: node, bl: v => v[language], operateTenant: deployment ? '' : 'tenant_a',
    answeringForTheDeployment: () => deployment,
    idpSession: permissions ? {permissions} : null,
    uiBadge: text => node('span', {text}), uiCertName: s => String(s), uiFingerprint: s => node('span', {text: s}),
    uiWhen: v => String(v), uiListen: v => String(v),
    uiToast: (message, kind) => toasts.push({message, kind}),
    uiModal: opts => { const m = {...opts, close() {}}; modals.push(m); return m; },
    uiState: (host, kind, message) => { host.children = [node('div', {text: message})]; },
    freshRender: () => () => true,
    apiFetch: api || (async () => ({ok: true, body: {}})),
    window: {dsseFormatTime: v => String(v)},
  });
  vm.runInContext(source, c);
  return {c, toasts, modals};
}

test('the server that answered is named by its kind on the Japanese screen', () => {
  // The server writes "region/node (control plane)" or "region/node (edge)".
  assert.match(go('admin_organization_setup.go'), /role = "control plane"/);
  assert.match(go('admin_organization_setup.go'), /region \+ "\/" \+ node \+ " \(" \+ role \+ "\)"/);
  const {c} = load();
  const asked = {en: 'Control plane', ja: '管理サーバー'};
  assert.equal(c.bl(c.pkiAnsweredBy('region-a/node-a (control plane)', asked)), '管理サーバー');
  assert.equal(c.bl(c.pkiAnsweredBy('region-b/edge-2 (edge)', asked)), 'DSSE Edge');
  assert.equal(c.bl(c.pkiAnsweredBy('region-a/cluster-1', asked)), '管理サーバー');
  assert.equal(load({language: 'en'}).c.bl(c.pkiAnsweredBy('region-a/node-a (control plane)', asked)), 'region-a/node-a (control plane)');
});

test('a map read through one machine says which kind, and never its internal name', async () => {
  const item = {id: 'node:edge', role: 'transport_server', subject: 'CN=edge.example', active: true, sha256: 'ab'};
  const {c} = load({deployment: true, api: async (method, path) => path === '/admin/pki/certificates'
    ? {ok: true, body: {items: [item], measured_on: 'region-a/node-a (control plane)'}}
    : {ok: true, body: {has_authority: false, tenant_cas: [], paths: [], refusals: [], anchors: []}}});
  const host = node('div');
  await c.loadCertMap(host);
  const shown = texts(host);
  assert.match(shown, /応答したサーバーは1台だけです（管理サーバー）/);
  assert.doesNotMatch(shown, /region-a|node-a|control plane/);
});

test('a certificate list that cannot be read is said in words, not as an HTTP status', async () => {
  const {c} = load({api: async (method, path, body, plane) => path === '/admin/pki/certificates'
    ? (plane === 'control' ? {ok: false, status: 503} : {ok: true, body: {items: []}})
    : {ok: true, body: {has_authority: false, tenant_cas: [], paths: [], refusals: [], anchors: []}}});
  const host = node('div');
  await c.loadCertMap(host);
  assert.match(texts(host), /管理サーバーから証明書を読み込めませんでした（サーバーが応答できませんでした）/);
  assert.doesNotMatch(texts(host), /HTTP/);
});

const served = {id: 'node:edge', role: 'transport_server', subject: 'CN=edge.example', active: true, sha256: 'ab',
  capabilities: ['replace', 'history', 'download'], pem: 'PEM'};

test('a tenant reads the history and is not offered a roll back the server refuses', async () => {
  const versions = {ok: true, body: {versions: [{version_no: 1, created_at: 't'}], node: 'n'}};
  for (const [deployment, label, rollBack] of [[false, '履歴', false], [true, '履歴・切り戻し', true]]) {
    const f = load({deployment, api: async () => versions});
    const card = f.c.certMapCard({item: served, nodes: [{plane: undefined, label: {en: 'Edge', ja: 'DSSE Edge'}}], active: true}, node('div'));
    const button = buttons(card).find(b => b.text === label);
    assert.ok(button, labels(card).join(' / '));
    await button.listeners.click();
    await new Promise(resolve => setImmediate(resolve));
    const listed = f.modals.at(-1).body[0];
    assert.equal(labels(listed).includes('戻す'), rollBack);
    assert.match(f.modals.at(-1).title, /DSSE Edge のサーバー証明書/, 'named by its role, not by the server key "edge"');
  }
});

test('vouching for a device is offered only to the operator', () => {
  for (const deployment of [false, true]) {
    const {c} = load({deployment});
    vm.runInContext('_pkiMapAnchorInfo = {"cd": {"sha256": "cd", "readiness": {"ready_pct": 50, "not_ready": [], "silent": ["mac-1"], "never_reported_anything": ["mac-1"]}}};', c);
    const card = c.certMapCard({item: {id: 'a', role: 'transport_anchor', sha256: 'cd', active: true}, nodes: [{label: {en: 'E', ja: 'E'}}], active: true}, node('div'));
    assert.equal(labels(card).some(l => /mac-1 が信頼していることを確認済みにする/.test(l)), deployment);
  }
});

test('renewing every device is not offered to a role that cannot write endpoints', () => {
  const item = {id: 'dica', role: 'device_issuing_ca', active: true, capabilities: ['download', 'renew_all']};
  for (const [permissions, offered] of [[['admin.certs.read', 'admin.endpoints.read'], false], [['admin.endpoints.write'], true], [null, true]]) {
    const {c} = load({permissions});
    const card = c.certMapCard({item, nodes: [{label: {en: 'E', ja: 'E'}}], active: true}, node('div'));
    assert.equal(labels(card).includes('すべての端末の証明書を更新'), offered, JSON.stringify(permissions));
  }
});

test('the roles that only read keep the facts and downloads of a tenant\'s authorities, and none of the acts', () => {
  const state = '_pkiInterceptionAuthority = {"has_authority": true, "staged": true, "root": {"subject": "CN=Old"}, ' +
    '"incoming_root": {"subject": "CN=New"}, "incoming_root_pem": "PEM"}; _pkiInterceptionRotation = {"may_promote": true};' +
    '_pkiTransportAuthority = {"has_authority": false}; _pkiTenantInterception = {"has_authority": true};';
  const reader = load({permissions: ['admin.certs.read', 'admin.enrollment.read']});
  vm.runInContext(state, reader.c);
  assert.deepEqual(labels(reader.c.tenantInterceptionControl(node('div'))), ['新しいルート証明書をダウンロード', 'Mac 用のプロファイルでダウンロード']);
  assert.deepEqual(labels(reader.c.tenantTransportAuthorityControl(node('div'))), []);
  assert.deepEqual(labels(reader.c.tenantInterceptionCAControl(node('div'))), []);
  const admin = load({permissions: ['admin.enrollment.write']});
  vm.runInContext(state, admin.c);
  assert.ok(labels(admin.c.tenantInterceptionControl(node('div'))).includes('新しいルート CA に切り替える'));
  assert.ok(labels(admin.c.tenantTransportAuthorityControl(node('div'))).includes('専用の名前と証明書を作る'));
});

test('the name card does not describe a change it offers no way to start', () => {
  const {c} = load();
  vm.runInContext('_pkiTransportAuthority = {"has_authority": true, "server_name": "t-abc.example", "renaming": false}; _pkiNameRename = {};', c);
  const card = c.tenantNameControl(node('div'));
  assert.doesNotMatch(texts(card), /変更の間|変更しても/);
  assert.match(texts(card), /t-abc\.example/);
  assert.deepEqual(labels(card), []);
});

test('the operator\'s rotation steps are said in the reader\'s words, and only the operator may stop tracking', async () => {
  const stages = ['this certificate is not being distributed yet', 'not yet trusted by: mac-1, win-2',
    'adoption cannot be measured on this node, so a switch cannot be confirmed', 'not yet seen on it: mac-1',
    'no device has handshaked onto it yet', 'switch only after every device trusts it',
    'the Edge is not presenting a certificate this one verifies', 'withdraw the others only after the switch is complete'];
  const ops = go('admin_pki_operations.go') + go('main.go');
  for (const s of stages) assert.ok(ops.includes(s.replace(/: .*/, ': ')) || ops.includes(s), s);
  assert.ok(ops.includes('" other certificate(s) still distributed"'));
  const {c} = load();
  for (const s of stages.concat(['3 other certificate(s) still distributed'])) {
    const ja = c.pkiStageBlockedText(s);
    assert.doesNotMatch(ja.replace(/mac-1|win-2|DSSE Edge/g, ''), /[A-Za-z]/, ja);
  }
  assert.equal(c.pkiStageBlockedText('not yet trusted by: mac-1, win-2'), 'まだ信頼していない端末：mac-1、win-2');
  assert.equal(c.pkiStageBlockedText('3 other certificate(s) still distributed'), 'ほかの証明書を、まだ3枚配布しています。');

  for (const deployment of [false, true]) {
    const calls = [];
    const f = load({deployment, api: async (method, path) => {
      calls.push([method, path]);
      if (path === '/admin/pki/certificates') return {ok: true, body: {items: [{id: 'a', role: 'transport_anchor', sha256: 'cd', active: true}]}};
      if (path === '/admin/pki/operations') {
        if (method === 'DELETE') return {ok: false, status: 403, body: {error: 'admin.certs.write required'}};
        return {ok: true, body: {in_flight: true, next_stage: 'switch', stages: [{key: 'switch', blocked: 'not yet seen on it: mac-1'}]}};
      }
      return {ok: true, body: {has_authority: false, tenant_cas: [], paths: [], refusals: [], anchors: []}};
    }});
    const host = node('div');
    await f.c.loadCertMap(host);
    assert.match(texts(host), /まだ新しい証明書で接続していない端末：mac-1/);
    const stop = buttons(host).find(b => b.text === '入れ替えの追跡をやめる');
    assert.equal(!!stop, deployment);
    if (stop) {
      await stop.listeners.click();
      assert.deepEqual(f.toasts.at(-1), {message: 'この操作をする権限がありません。', kind: 'err'});
    }
  }
});

test('the Certificates screen no longer says 判断 for a decision, nor offers a retirement it has no button for', () => {
  assert.doesNotMatch(source, /判断/);
  assert.doesNotMatch(source, /廃止できます/);
  assert.doesNotMatch(source, /so this one can be retired/);
});
