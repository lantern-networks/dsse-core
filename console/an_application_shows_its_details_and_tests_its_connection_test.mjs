// Applications (0.5.2): publishing ends with a connection test of what was just published, and each application
// opens its details — how it is published and where it goes, the rules that name it (directly or through a group it
// is in, as the server resolves the group), each opening in its own screen, and the last connection test run here.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('./applications.js', import.meta.url), 'utf8');

function harness(lang, routes) {
  const calls = [], modals = [], opened = [], fields = {};
  class Node {
    constructor(tag, attrs = {}, children = []) {
      Object.assign(this, attrs); this.tag = tag; this.style = {}; this.children = []; this.listeners = [];
      if (attrs.onClick) this.listeners.push(attrs.onClick);
      for (const c of [children].flat(Infinity)) if (c != null) this.children.push(c);
    }
    appendChild(x) { this.children.push(x); return x; }
    addEventListener(k, f) { if (k === 'click') this.listeners.push(f); }
    setAttribute() {}
    querySelector() { return this.input || (this.input = new Node('input')); }
    set innerHTML(_) { this.children = []; }
    async click() { if (this.disabled) return; for (const f of this.listeners) await f({ preventDefault() {} }); if (this.onclick) await this.onclick(); }
  }
  const c = vm.createContext({
    Node, bl: (v) => v[lang], el: (tag, attrs, children) => new Node(tag, attrs || {}, children),
    uiBadge: (text, kind) => new Node('badge', { text, kind }), uiWhen: () => 'WHEN', uiToast() {},
    uiModal: (spec) => { const m = { spec, closed: false, close() { m.closed = true; } }; modals.push(m); return m; },
    uiField: (f) => { const n = new Node('div'); fields[f.name] = { value: f.value || '', el: n, get() { return this.value; }, validate: () => true, focus() {}, setError() {} }; return fields[f.name]; },
    document: { getElementById: () => ({}) }, window: {},
    rulesOpen: (plane, id) => opened.push(plane + ' ' + id),
    accessBadge: (access) => new Node('badge', { text: 'access:' + access }),
    apiFetch: async (method, path, body) => {
      calls.push(method + ' ' + path);
      const r = routes(method, path, body);
      if (r === undefined) throw new Error('unexpected ' + method + ' ' + path);
      return r;
    },
  });
  vm.runInContext(source, c);
  vm.runInContext('renderApplicationsView=()=>{}', c);
  const all = (n) => (n && typeof n === 'object' ? [n, ...(n.children || []).flatMap(all)] : []);
  const text = (n) => all(n).map((x) => x.text || '').filter(Boolean).join(' | ');
  return { c, calls, modals, opened, fields, all, text, settle: async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r)); } };
}

const wiki = { application_id: 'wiki', name: 'Wiki', application_type: 'private_app', status: 'active', application_sensitivity: 'normal',
  published: true, publish_protocol: 'web', destination: 'wiki.corp.example', destination_port: 443, connector_group_id: 'site-tokyo' };
const reachable = { status: 'ok', reachable: true, destination: { host: 'wiki.corp.example', port: 443 }, probe: { dns: { attempted: true, ok: true }, tcp: { attempted: true, ok: true } } };
const routes = ({ rules = true } = {}) => (method, path) => {
  if (path === '/admin/sites') return { ok: true, body: { sites: [{ site_id: 'site-tokyo', name: 'Tokyo office' }] } };
  if (path === '/admin/rules?plane=east_west') return rules ? { ok: true, body: [
    { id: 'rule-1', name: 'Staff to wiki', destination: ['app-wiki'], action: { access: 'allow' }, direction: 'outbound' },
    { id: 'rule-2', name: 'Staff to tools', destination: ['grp-tools'], action: { access: 'authenticate' } },
    { id: 'rule-3', name: 'Other', destination: ['grp-other', 'ep-x'], action: { access: 'deny' } },
    { id: 'rule-4', name: 'Inbound', destination: ['app-wiki'], action: { access: 'allow' }, direction: 'inbound' },
  ] } : { ok: false, status: 403, body: {} };
  if (path === '/admin/rules?plane=egress') return { ok: true, body: [{ id: 'rule-9', name: '', destination: ['app-wiki'], action: { access: 'deny' } }] };
  if (path === '/admin/assets/groups') return { ok: true, body: [{ id: 'grp-tools', alias: 'Tools' }, { id: 'grp-other', alias: 'Other' }, { id: 'grp-unused', alias: 'Unused' }] };
  if (path === '/admin/assets/groups/grp-tools/members') return { ok: true, body: ['app-jira', 'app-wiki'] };
  if (path === '/admin/assets/groups/grp-other/members') return { ok: true, body: ['ep-y'] };
  if (method === 'POST' && path === '/admin/applications/wiki/reachability') return { ok: true, body: reachable };
  return undefined;
};

test('the details say how the app is published, where it goes, and the rules that name it', async () => {
  const h = harness('ja', routes());
  const m = h.c.openAppDetails(wiki);
  await h.settle();
  const t = h.text({ children: m.spec.body });
  assert.match(t, /Web アプリとして公開中/);
  assert.match(t, /wiki\.corp\.example:443/);
  assert.match(t, /Tokyo office/);
  assert.match(t, /Staff to wiki/);
  assert.match(t, /Staff to tools \| グループ「Tools」に含まれるため/);
  assert.match(t, /（名前のないルール）/, 'the Internet Access rule without a name');
  assert.doesNotMatch(t, /Other|Inbound/, 'a group it is not in, and an incoming rule, are not listed');
  assert.ok(!h.calls.includes('GET /admin/assets/groups/grp-unused/members'), 'only the groups rules name are asked');
  const links = h.all({ children: m.spec.body }).filter((n) => n.tag === 'a');
  assert.deepEqual(links.map((a) => a.text), ['「コネクター経由のアクセス」を開く', '「コネクター経由のアクセス」を開く', '「インターネットアクセス」を開く']);
  await links[1].click();
  assert.deepEqual(h.opened, ['east_west rule-2']);
  assert.equal(m.closed, true);
});

test('the last test is shown, and a test run from the details replaces it', async () => {
  const h = harness('en', routes());
  let m = h.c.openAppDetails(wiki);
  await h.settle();
  assert.match(h.text({ children: m.spec.body }), /Last test \| Not tested yet/);
  const run = m.spec.footer.find((b) => b.text === 'Test reachability');
  await run.click();
  assert.equal(h.calls.filter((x) => x.endsWith('/reachability')).length, 1);
  assert.match(h.text({ children: m.spec.body }), /Last test \| Reachable \|\s+WHEN/);
  m = h.c.openAppDetails(wiki);
  await h.settle();
  assert.match(h.text({ children: m.spec.body }), /Last test \| Reachable \|\s+WHEN/, 'kept for the next opening');
  const range = h.c.openAppDetails({ ...wiki, application_id: 'lan', destination: '10.0.0.0/24', publish_protocol: 'network' });
  assert.ok(!range.spec.footer.some((b) => b.text === 'Test reachability'), 'a range has no single host to test');
  assert.match(h.text({ children: range.spec.body }), /Published as a network route/);
});

test('rules that cannot be read are said so, and an unpublished app says it', async () => {
  const h = harness('ja', routes({ rules: false }));
  const m = h.c.openAppDetails({ ...wiki, published: false });
  await h.settle();
  const t = h.text({ children: m.spec.body });
  assert.match(t, /ルールを読み込めませんでした。/);
  assert.match(t, /未公開/);
  assert.ok(!m.spec.footer.some((b) => b.text === '接続テスト'), 'an app that is not published has no route to test');
});

test('publishing ends with a connection test the reader runs, through the published app', async () => {
  const h = harness('en', (method, path, body) => {
    if (method === 'POST' && path === '/admin/applications/wiki/publish') return { ok: true, status: 200, body: { schema_version: 'application_publish.v1',
      application: wiki, review: { published_route: true, policy_assigned: true, users_allowed_now: 3 } } };
    return routes()(method, path, body);
  });
  h.c.openPublishWizard({});
  const m = h.modals.at(-1);
  h.fields.pub_id.value = 'wiki'; h.fields.pub_name.value = 'Wiki'; h.fields.pub_dest.value = 'wiki.corp.example'; h.fields.pub_site.value = 'site-tokyo';
  await m.spec.footer[1].click();
  const review = m.spec.body.at(-1);
  assert.equal(h.calls.filter((x) => x.endsWith('/reachability')).length, 0, 'nothing is probed until asked');
  assert.match(h.text(review), /Check the connection/);
  const button = h.all(review).find((n) => n.tag === 'button' && n.text === 'Test reachability');
  await button.click();
  assert.equal(h.calls.filter((x) => x.endsWith('/reachability')).length, 1);
  assert.equal(h.calls.filter((x) => x.endsWith('/publish')).length, 1, 'publishing is not repeated');
  assert.match(h.text(review), /Reachable/);
  assert.equal(button.textContent, 'Re-test');
});

// 0.5.3: tested right after publishing, the DSSE Edge did not have the app yet and tested a placeholder destination.
test('a test right after publishing waits until the DSSE Edge has what was published', async () => {
  const notYet = { ok: false, status: 409, body: { code: 'application_not_on_this_edge', error: 'x' } };
  const old = { ok: true, body: { ...reachable, destination: { host: 'old.corp.example', port: 443 } } };
  const run = async (answers) => {
    let asked = 0, waits = 0;
    const h = harness('ja', () => answers[Math.min(asked++, answers.length - 1)]);
    h.c.setTimeout = (f) => { waits++; f(); };
    const box = h.c.el('div', {});
    const res = await h.c.reachRender(box, { ...wiki, destination: 'Wiki.corp.example' });
    return { res, asked, waits, text: h.text(box) };
  };
  const arrived = await run([notYet, old, { ok: true, body: reachable }]);
  assert.equal(arrived.asked, 3);
  assert.equal(arrived.res.destination.host, 'wiki.corp.example');
  const never = await run([notYet]);
  assert.equal(never.res, null);
  assert.match(never.text, /まだ DSSE Edge に届いていません/);
  assert.equal(never.waits, 20, 'it stops waiting');
  const at_once = await run([{ ok: true, body: reachable }]);
  assert.equal(at_once.waits, 0);
  const refused = await run([{ ok: false, status: 403, body: {} }]);
  assert.equal(refused.waits, 0, 'any other refusal is shown at once');
});
