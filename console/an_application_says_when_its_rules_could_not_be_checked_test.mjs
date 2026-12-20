// An application's details list the rules that name it through a group by the group's members as the control plane
// resolves them — the same answer the rules are compiled with — and a group list or a group's members that cannot be
// read is said so, never shown as "No rule names this app." (0.5.2, review R6-4).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('./applications.js', import.meta.url), 'utf8');
const app = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
const routing = {};
vm.runInNewContext(app.slice(app.indexOf('const CP_AUTHORED_WRITES = ['), app.indexOf('function baseForPlane')) +
  '\nglobalThis.cpAuthoritative = cpAuthoritative;', routing);

// answer(where, path) is what the control plane ("control") or an Edge ("edge") says; apiFetch goes where the
// Console sends a read that names no plane. undefined = the request fails on the network.
function harness(lang, answer) {
  class Node {
    constructor(tag, attrs = {}, children = []) {
      Object.assign(this, attrs); this.tag = tag; this.children = [];
      for (const c of [children].flat(Infinity)) if (c != null) this.children.push(c);
    }
    appendChild(x) { this.children.push(x); return x; }
    addEventListener() {}
    set innerHTML(_) { this.children = []; }
  }
  const c = vm.createContext({
    bl: (v) => v[lang], el: (tag, attrs, children) => new Node(tag, attrs || {}, children),
    uiBadge: (text) => new Node('badge', { text }), uiWhen: () => 'WHEN', uiToast() {},
    uiModal: (spec) => ({ spec, close() {} }), document: { getElementById: () => ({}) }, window: {},
    rulesOpen() {}, accessBadge: (access) => new Node('badge', { text: 'access:' + access }),
    apiFetch: async (method, path, body, plane) => {
      const where = plane || (routing.cpAuthoritative(method, path) ? 'control' : 'edge');
      const r = answer(where, path);
      if (r === undefined) throw new TypeError('Failed to fetch');
      return r;
    },
  });
  vm.runInContext(source, c);
  const all = (n) => (n && typeof n === 'object' ? [n, ...(n.children || []).flatMap(all)] : []);
  const text = (n) => all(n).map((x) => x.text || '').filter(Boolean).join(' | ');
  return { c, text, settle: async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r)); } };
}

const wiki = { application_id: 'wiki', name: 'Wiki', application_type: 'private_app', status: 'active', published: true, publish_protocol: 'web' };
// The only rule that names Wiki names it through the group Tools.
const ok = (body) => ({ ok: true, status: 200, body });
const failed = (status) => ({ ok: false, status, body: { error: 'x' } });
const base = (where, path) => {
  if (path === '/admin/rules?plane=east_west') return ok([{ id: 'rule-2', name: 'Staff to tools', destination: ['grp-tools'], action: { access: 'allow' } }]);
  if (path === '/admin/rules?plane=egress') return ok([]);
  if (path === '/admin/assets/groups') return ok([{ id: 'grp-tools', alias: 'Tools' }]);
  return null;
};
const open = async (lang, answer) => {
  const h = harness(lang, answer);
  const m = h.c.openAppDetails(wiki);
  await h.settle();
  return h.text({ children: m.spec.body });
};

test('a group just changed is read where it was changed', async () => {
  // Wiki was just added to Tools; the Edge has not pulled it yet.
  const added = await open('en', (where, path) => path.endsWith('/members') ? ok(where === 'control' ? ['app-wiki'] : []) : base(where, path));
  assert.match(added, /Staff to tools \| through the group Tools/);
  // And just taken out of it.
  const removed = await open('en', (where, path) => path.endsWith('/members') ? ok(where === 'control' ? [] : ['app-wiki']) : base(where, path));
  assert.doesNotMatch(removed, /Staff to tools/);
  assert.match(removed, /No rule names this app\./);
});

for (const [what, fails] of [
  ['the group list', (path) => path === '/admin/assets/groups'],
  ['the group\'s members', (path) => path.endsWith('/members')],
]) {
  for (const [how, reply, en, ja] of [
    ['403', failed(403), /Some rules could not be checked: you may not read the groups they name\./, /一部のルールを確認できませんでした。ルールの宛先のグループを読む権限がない可能性があります。/],
    ['503', failed(503), /Some rules could not be checked\. Open this again later\./, /一部のルールを確認できませんでした。時間をおいて、もう一度開いてください。/],
    ['a network failure', undefined, /Some rules could not be checked\. Open this again later\./, /一部のルールを確認できませんでした。時間をおいて、もう一度開いてください。/],
  ]) {
    test(what + ' answering ' + how + ' is not taken for no rule', async () => {
      const answer = (where, path) => fails(path) ? reply : (path.endsWith('/members') ? ok(['app-wiki']) : base(where, path));
      const en_ = await open('en', answer);
      assert.match(en_, en);
      assert.doesNotMatch(en_, /No rule names this app/);
      const ja_ = await open('ja', answer);
      assert.match(ja_, ja);
      assert.doesNotMatch(ja_, /このアプリを宛先にしたルールはありません/);
    });
  }
}

test('only answers that were read count as none', async () => {
  assert.match(await open('en', (where, path) => path.endsWith('/members') ? ok([]) : base(where, path)), /No rule names this app\./);
  assert.match(await open('ja', (where, path) => path === '/admin/assets/groups' ? ok([]) : base(where, path)), /このアプリを宛先にしたルールはありません。/);
  // A rule that names the app itself is listed even when a group could not be checked, and the gap is still said.
  const both = await open('en', (where, path) => {
    if (path === '/admin/rules?plane=egress') return ok([{ id: 'rule-9', name: 'Wiki out', destination: ['app-wiki'], action: { access: 'deny' } }]);
    if (path.endsWith('/members')) return failed(503);
    return base(where, path);
  });
  assert.match(both, /Some rules could not be checked/);
  assert.match(both, /Wiki out/);
});
