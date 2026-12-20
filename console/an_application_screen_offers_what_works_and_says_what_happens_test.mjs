// Applications, found writing the help (0.5.2): read-only roles saw Add, Publish, Edit and Delete and met refusals in
// English; the list showed "disabled" and 中 (a value the form does not offer); the connection test was offered for an
// app with no route and reported "no connector"; "Review & Publish" had no review; the site could be left empty and the
// publish said "Published route: yes"; the IP hint claimed a DNS lookup that is never made; the collision panel showed
// the server's English, a permission name and "published_app:<id>".
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('./applications.js', import.meta.url), 'utf8');

function el(tag, props = {}, children = []) {
  const n = { tag, ...props, style: {}, children: [], handlers: {},
    appendChild(c) { if (c != null) this.children.push(c); return c; },
    addEventListener(ev, fn) { this.handlers[ev] = fn; }, setAttribute() {}, querySelector() { return this.inner || (this.inner = el('select')); } };
  Object.defineProperty(n, 'innerHTML', { set() { this.children = []; }, get() { return ''; } });
  for (const c of [children].flat(Infinity)) if (c != null) n.appendChild(c);
  return n;
}
const all = (n) => (n && typeof n === 'object' ? [n, ...(n.children || []).flatMap(all)] : []);
const texts = (n) => all(n).map((x) => x.text).filter((t) => typeof t === 'string');

function screen({ lang = 'en', permissions, apps = [], responses = {} } = {}) {
  const states = [], toasts = [], fields = {}, modals = [];
  const context = vm.createContext({
    idpSession: permissions ? { permissions } : null, el, Node: Object,
    bl: (x) => x[lang] || x.en, uiBadge: (text, kind) => el('badge', { text, kind }),
    uiState: (host, kind, message) => states.push({ kind, message }), freshRender: () => () => true,
    uiToast: (message, kind) => toasts.push({ message, kind }),
    uiField: (spec) => { const f = { spec, value: spec.value || '', el: el('div'), get() { return this.value; }, validate() { return !spec.required || this.value !== ''; }, focus() {}, setError(m) { this.error = m; } }; fields[spec.name] = f; return f; },
    uiModal: (spec) => { modals.push(spec); return { close() {} }; },
    document: { getElementById: () => el('main'), body: { appendChild() {} } },
    apiFetch: async (method, path, body) => {
      if (responses[method + ' ' + path]) return responses[method + ' ' + path](body);
      if (method === 'GET' && path === '/admin/applications') return { ok: true, status: 200, body: { applications: apps } };
      if (method === 'GET' && path === '/admin/sites') return { ok: true, status: 200, body: { sites: [{ site_id: 'site-7f3a', name: 'Tokyo' }] } };
      throw new Error('unexpected ' + method + ' ' + path);
    },
  });
  vm.runInContext(source, context);
  return { context, states, toasts, fields, modals };
}

const published = { application_id: 'wiki', name: 'Wiki', application_type: 'private_app', published: true, status: 'active', application_sensitivity: 'medium' };
const added = { application_id: 'erp', name: 'ERP', application_type: 'private_app', published: false, status: 'disabled', application_sensitivity: 'normal' };
const configured = { application_id: 'ssh', name: 'SSH', application_type: 'private_app', published: false, status: 'draft', application_sensitivity: 'high', route_ref: 'route_profile_configured' };

async function render(opts) {
  const s = screen(opts);
  const content = el('main');
  s.context.renderApplicationsView(content);
  await new Promise((r) => setImmediate(r));
  return { ...s, content };
}

test('a read-only role is offered no change; an administrator is', async () => {
  const reader = await render({ permissions: ['admin.applications.read'], apps: [published, added] });
  const buttons = all(reader.content).filter((n) => n.tag === 'button').map((n) => n.text);
  assert.deepEqual(buttons.filter((t) => t !== 'Reload'), ['Test reachability'], 'only the connection test, on the published app');
  const writer = await render({ permissions: ['admin.applications.read', 'admin.applications.write'], apps: [published] });
  const offered = all(writer.content).filter((n) => n.tag === 'button').map((n) => n.text);
  for (const b of ['+ Publish private app', '+ Add application', 'Edit', 'Test reachability', 'Unpublish', 'Delete']) assert.ok(offered.includes(b), b);
});

test('the connection test is offered only where there is a route to test', () => {
  const { context } = screen();
  assert.equal(context.appTestable(published), true);
  assert.equal(context.appTestable(configured), true, 'a route from the deployment configuration');
  assert.equal(context.appTestable(added), false, 'not published and disabled');
  assert.equal(context.appTestable({ ...published, status: 'disabled' }), false);
  assert.equal(context.appTestable({ ...added, status: 'active' }), false, 'added but never published');
});

// An app published as an address range was offered the test, and the server sent the range to the connector as the
// host: the test always failed. A range has no single host to test, and the server refuses it by code.
test('an app whose destination is an address range is not offered the connection test; one host still is', async () => {
  const { context } = screen();
  const lan = { ...published, application_id: 'lan', name: 'LAN', publish_protocol: 'network', destination: '10.20.0.0/16' };
  assert.equal(context.appTestable(lan), false, 'an IPv4 range');
  assert.equal(context.appTestable({ ...lan, destination: ' fd00:20::/64 ' }), false, 'an IPv6 range');
  assert.equal(context.appTestable({ ...lan, publish_protocol: 'web', destination: '10.20.0.0/24' }), false, 'a range whatever the app type');
  assert.equal(context.appTestable({ ...lan, destination: '10.30.0.5' }), true, 'one address published as a network route');
  assert.equal(context.appTestable({ ...published, publish_protocol: 'web', destination: 'wiki.internal.example.com' }), true, 'a web app');
  assert.equal(context.appTestable({ ...published, publish_protocol: 'tcp', destination: 'pg.internal.example.com' }), true, 'a TCP app');
  for (const notRange of ['10.0.0.0/33', '010.0.0.0/8', 'wiki/path', '', undefined]) assert.equal(context.appDestinationIsRange(notRange), false, String(notRange));

  const s = await render({ lang: 'ja', permissions: ['admin.applications.read'], apps: [lan, published] });
  const rows = all(s.content).filter((n) => n.tag === 'tr');
  const offered = (id) => all(rows.find((r) => texts(r).includes(id))).filter((n) => n.tag === 'button').map((n) => n.text);
  assert.deepEqual(offered('lan'), [], 'no test for the range');
  assert.deepEqual(offered('wiki'), ['接続テスト']);

  const refusal = { status: 400, body: { error: 'application lan has an address range as its destination, which has no single host to test', code: 'range_route_not_testable' } };
  assert.equal(screen({ lang: 'ja' }).context.appsRefusal(refusal), '宛先がアドレス範囲のアプリは、接続テストできません。');
  assert.equal(screen({ lang: 'en' }).context.appsRefusal(refusal), 'An app whose destination is an address range has no single host to test.');
});

test('status and sensitivity are words; the stored default "medium" is Normal', async () => {
  const s = await render({ lang: 'ja', permissions: ['*'], apps: [published, added, configured] });
  const shown = texts(s.content);
  for (const w of ['無効', '下書き', '標準', '高']) assert.ok(shown.includes(w), w);
  for (const raw of ['disabled', 'draft', 'medium', '中']) assert.ok(!shown.includes(raw), raw);
  assert.equal(s.context.appSensitivityLabel('medium'), '標準');
});

test('the form keeps a stored medium as the one Normal option and names a draft', () => {
  const s = screen({ lang: 'ja' });
  s.context.openAppForm({}, { ...configured, application_sensitivity: 'medium' });
  const sens = s.fields.sensitivity.spec.options;
  assert.deepEqual(JSON.parse(JSON.stringify(sens.map((o) => [o.value, o.label]))), [['low', '低'], ['medium', '標準'], ['high', '高']]);
  assert.equal(s.fields.status.spec.options.find((o) => o.value === 'draft').label, '下書き');
});

test('the empty list and the view say that a published internal app is what rules choose', async () => {
  const s = await render({ lang: 'ja', permissions: ['*'], apps: [] });
  assert.match(s.states.at(-1).message, /社内アプリは、公開するとルールの宛先として選べるようになります/);
  assert.doesNotMatch(source, /追加すると、ルールで指定できるようになります/);
  assert.ok(texts(s.content).includes('社内アプリと SaaS アプリです。公開した社内アプリは、ルールの宛先として選べます。'));
});

test('publishing says Publish, needs a site, and names sites by their names', async () => {
  const s = screen({ lang: 'ja', permissions: ['*'] });
  s.context.openPublishWizard({});
  await new Promise((r) => setImmediate(r));
  const modal = s.modals.at(-1);
  assert.equal(modal.footer[1].text, '公開');
  assert.equal(s.fields.pub_site.spec.required, true);
  const options = all(s.fields.pub_site.el.querySelector()).filter((n) => n.tag === 'option').map((n) => n.text);
  assert.ok(options.includes('Tokyo') && !options.some((o) => o.includes('site-7f3a')), options.join(' | '));
  // Nothing is sent without a site.
  Object.assign(s.fields.pub_id, { value: 'jira' }); s.fields.pub_name.value = 'Jira'; s.fields.pub_dest.value = 'jira.internal';
  let sent = 0; s.context.apiFetch = async () => { sent++; return { ok: false, status: 500 }; };
  await modal.footer[1].onclick();
  assert.equal(sent, 0);
});

test('the IP hint claims no lookup', () => {
  assert.doesNotMatch(source, /DNS 名が見つからなかったアドレス/);
  assert.doesNotMatch(source, /No DNS name resolved for/);
  assert.match(source, /IP アドレスかアドレス範囲が入力されています/);
});

test('a CIDR collision is said in the reader\'s words, without permission names or internal sources', async () => {
  const collision = { ok: false, status: 409, body: { error: 'cidr_route_collision', ambiguous: true,
    collisions: [{ cidr: '10.0.0.0/16', with_cidr: '10.0.1.0/24', relation: 'contains', source: 'published_app:erp' },
      { cidr: '10.0.0.0/16', with_cidr: '10.0.0.0/16', relation: 'equal', source: 'site:site-7f3a' }],
    choices: [{ id: 'use_fqdn', recommended: true, label: 'Use an FQDN route instead of a CIDR' },
      { id: 'high_risk_override', label: 'Override with explicit high-risk approval', requires_permission: 'admin.connectors.write' }] } };
  for (const [permissions, offered] of [[['admin.applications.write', 'admin.connectors.write'], true], [['admin.applications.write'], false]]) {
    const s = screen({ lang: 'ja', permissions, responses: { 'POST /admin/applications/net/publish': () => collision } });
    s.context.openPublishWizard({});
    await new Promise((r) => setImmediate(r));
    Object.assign(s.fields.pub_id, { value: 'net' }); s.fields.pub_name.value = 'Net'; s.fields.pub_dest.value = '10.0.0.0/16'; s.fields.pub_site.value = 'site-7f3a';
    const modal = s.modals.at(-1);
    await modal.footer[1].onclick();
    const panel = modal.body.at(-1);
    const said = texts(panel).join('\n');
    assert.match(said, /公開中のアプリ「erp」/);
    assert.match(said, /サイト「Tokyo」のネットワーク/);
    assert.match(said, /CIDR ではなく、ホスト名（FQDN）で公開する（推奨）/);
    assert.doesNotMatch(said, /admin\.connectors\.write|published_app:|site:|Use an FQDN|contains/);
    assert.equal(all(panel).some((n) => n.type === 'checkbox'), offered);
    if (!offered) assert.match(said, /コネクターを変更する権限が必要です/);
  }
});

test('a refusal is said in Japanese, and a failed layer keeps the connector\'s English only on hover', async () => {
  const s = screen({ lang: 'ja' });
  assert.equal(s.context.appsRefusal({ status: 403, body: { error: 'admin permission admin.applications.write is required' } }), 'この操作をする権限がありません。');
  assert.equal(s.context.appsRefusal({ status: 400, body: { error: 'destination is required to publish an application' } }), '社内の宛先を入力してください。');
  assert.match(s.context.appsRefusal({ status: 0 }), /反映されたかどうか確かめられませんでした/);
  const en = screen({ lang: 'en' });
  assert.equal(en.context.appsRefusal({ status: 409, body: { error: 'something specific' } }), 'something specific');

  const probe = { status: 'ok', reachable: false, failure_layer: 'tcp', probe: { dns: { attempted: true, ok: true, latency_ms: 2 }, tcp: { attempted: true, ok: false, error: 'dial tcp 10.0.0.5:443: i/o timeout' } } };
  const t = screen({ lang: 'ja', responses: { 'POST /admin/applications/wiki/reachability': () => ({ ok: true, status: 200, body: probe }) } });
  t.context.Node = Object;
  await t.context.testReachability(published);
  await new Promise((r) => setImmediate(r));
  const body = t.modals.at(-1).body[0];
  assert.ok(!texts(body).some((x) => /i\/o timeout/.test(x)), 'the English error is not on the Japanese screen');
  assert.ok(all(body).some((n) => n.title === 'dial tcp 10.0.0.5:443: i/o timeout'), 'it is kept on hover');
});

test('no raw HTTP status or "Error:" reaches the reader', () => {
  assert.doesNotMatch(source, /uiState\([^)]*"HTTP "/);
  assert.doesNotMatch(source, /uiToast\(String\(e\)/);
  assert.doesNotMatch(source, /errLine\(String\(e\)\)/);
  assert.doesNotMatch(source, /res\.route_error\.message \|\|/);
});

test('an app tested by a TCP connection is shown as one, never as a TLS or HTTP failure', async () => {
  const notAttempted = { attempted: false, ok: false };
  const answers = [
    // What the server sends for an app published as TCP.
    { status: 'ok', reachable: true, destination: { host: 'db.internal', port: 5432, probe_protocol: 'tcp' },
      probe: { protocol: 'tcp', reachable: true, dns: { attempted: true, ok: true }, tcp: { attempted: true, ok: true, latency_ms: 3 }, tls: notAttempted, http: notAttempted } },
    // A connector that still probes the whole web stack: its TLS failure is not this app's.
    { status: 'ok', reachable: false, failure_layer: 'tls', suggested_action: 'Check the destination TLS listener and certificate.',
      destination: { host: 'db.internal', port: 5432, probe_protocol: 'tcp' },
      probe: { reachable: false, failure_layer: 'tls', dns: { attempted: true, ok: true }, tcp: { attempted: true, ok: true }, tls: { attempted: true, ok: false, error: 'tls: first record does not look like a TLS handshake' }, http: notAttempted } },
  ];
  for (const lang of ['ja', 'en']) {
    for (const probe of answers) {
      const t = screen({ lang, responses: { 'POST /admin/applications/wiki/reachability': () => ({ ok: true, status: 200, body: probe }) } });
      await t.context.testReachability(published);
      await new Promise((r) => setImmediate(r));
      const said = texts(t.modals.at(-1).body[0]).join('\n');
      assert.ok(!said.includes('TLS') && !said.includes('HTTP'), said);
      assert.match(said, lang === 'ja' ? /接続できます/ : /Reachable/);
      assert.match(said, lang === 'ja' ? /このアプリは、TCP で接続できるかどうかだけを確かめました。/ : /tested by a TCP connection only/);
      assert.doesNotMatch(said, /失敗したレイヤー|Failure layer/);
    }
  }
  // A web app keeps its TLS and HTTP rows.
  const web = { status: 'ok', reachable: true, destination: { host: 'wiki.internal', port: 443, probe_protocol: 'web' },
    probe: { dns: { attempted: true, ok: true }, tcp: { attempted: true, ok: true }, tls: { attempted: true, ok: true }, http: { attempted: true, ok: true } } };
  const w = screen({ lang: 'ja', responses: { 'POST /admin/applications/wiki/reachability': () => ({ ok: true, status: 200, body: web }) } });
  await w.context.testReachability(published);
  await new Promise((r) => setImmediate(r));
  const said = texts(w.modals.at(-1).body[0]);
  assert.ok(said.includes('TLS') && said.includes('HTTP'));
});

// The connection test showed the site's certificate and did not say whether the DSSE Edge trusts it (0.5.2, A9). The
// server now checks the chain the connector reports; the screen says the verdict and why, in the reader's language,
// with the verifier's own sentence on hover.
test('the connection test says whether the site certificate is trusted, and why not', async () => {
  const tested = (trust) => ({ status: 'ok', reachable: true, destination: { host: 'wiki.internal', port: 443, probe_protocol: 'web' },
    probe: { dns: { attempted: true, ok: true }, tcp: { attempted: true, ok: true }, tls: { attempted: true, ok: true }, http: { attempted: true, ok: true },
      tls_cert: { subject: 'wiki.internal', issuer: 'Head office CA', not_after: '2027-01-01T00:00:00Z' } },
    ...(trust ? { certificate_trust: trust } : {}) });
  const cases = [
    [{ trusted: true, reason: 'trusted_internal_ca', internal_ca: 'Head office CA' },
      'Trusted: issued by Head office CA, added in Internal site certificates.', '信頼できます。「社内サイトの証明書」に登録した「Head office CA」が発行しています。'],
    [{ trusted: true, reason: 'trusted_public_ca' }, 'Trusted: issued by a public CA.', '信頼できます。公開の CA が発行しています。'],
    [{ trusted: false, reason: 'unknown_authority', detail: 'x509: certificate signed by unknown authority' },
      'Not trusted: it was not issued by a public CA or by a CA added in Internal site certificates. Add the CA that issued it there.',
      '信頼できません。公開の CA も、「社内サイトの証明書」に登録した CA も、この証明書を発行していません。発行した CA を「社内サイトの証明書」に登録してください。'],
    [{ trusted: false, reason: 'expired', detail: 'x509: certificate has expired' }, 'Not trusted: the certificate has expired.', '信頼できません。証明書の有効期限が切れています。'],
    [{ trusted: false, reason: 'name_mismatch', detail: 'x509: certificate is valid for other.internal' },
      'Not trusted: the certificate was not issued for the name tested.', '信頼できません。証明書は、テストした名前に対して発行されていません。'],
    [{ trusted: false, reason: 'chain_not_reported' },
      'Not checked: this connector does not report the certificate. Update the connector.', '確かめていません。このコネクターは証明書を報告しません。コネクターを更新してください。'],
  ];
  for (const [trust, en, ja] of cases) {
    for (const [lang, want] of [['en', en], ['ja', ja]]) {
      const t = screen({ lang, responses: { 'POST /admin/applications/wiki/reachability': () => ({ ok: true, status: 200, body: tested(trust) }) } });
      await t.context.testReachability(published);
      await new Promise((r) => setImmediate(r));
      const body = t.modals.at(-1).body[0];
      const said = texts(body);
      assert.ok(said.includes(want), lang + ': ' + said.join(' | '));
      assert.ok(said.includes(lang === 'ja' ? '証明書の確認' : 'Certificate check'));
      if (trust.detail) {
        assert.ok(!said.some((x) => x.includes(trust.detail)), 'the verifier sentence is not printed');
        assert.ok(all(body).some((n) => n.title === trust.detail), 'it is kept on hover');
      }
    }
  }
  // A server that does not judge the certificate shows no verdict.
  const t = screen({ lang: 'en', responses: { 'POST /admin/applications/wiki/reachability': () => ({ ok: true, status: 200, body: tested(null) }) } });
  await t.context.testReachability(published);
  await new Promise((r) => setImmediate(r));
  assert.ok(!texts(t.modals.at(-1).body[0]).includes('Certificate check'));
});
