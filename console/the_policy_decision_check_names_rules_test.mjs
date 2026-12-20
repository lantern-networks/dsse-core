import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

// Found writing the Policy decision check help (0.5.2): a rule made on Internet Access showed as "Rule rule-12",
// one rule showed on two rows ("Winner" and "Overridden"), the built-in rules kept their English names, the
// sign-in decision was "Re-verify" here and "Verify" there, the codes decrypt_allowlist / apple_push and an
// English note from the API were on the Japanese screen, a reader who may not change rules was given the
// Disable button and a bare "HTTP 403", and the hint sent readers to Connector Access, whose rules are not here.
const read = (name) => readFileSync(new URL('./' + name, import.meta.url), 'utf8');
const source = read('effective_policy.js');

class Node {
  constructor(tag, attrs = {}, children = []) {
    this.tag = tag; this.attrs = attrs; this.children = []; this.style = {}; this.events = {};
    this.text = attrs.text || '';
    for (const c of [children].flat(Infinity)) if (c != null) this.appendChild(c);
  }
  appendChild(c) { this.children.push(c); return c; }
  addEventListener(name, fn) { this.events[name] = fn; }
  set innerHTML(_) { this.children = []; this.text = ''; }
  get textContent() { return this.text + this.children.map((c) => typeof c === 'string' ? c : c.textContent).join(' '); }
}
const all = (n) => [n, ...(n.children || []).filter((c) => typeof c === 'object').flatMap(all)];

function load(lang, extra = {}) {
  const el = (tag, attrs, children) => new Node(tag, attrs || {}, children);
  const context = vm.createContext({
    el, bl: (o) => (o && (o[lang] || o.en)) || '', uiBadge: (text, kind) => new Node('badge', { text, kind }),
    uiState: (host, kind, message) => { host.innerHTML = ''; host.appendChild(new Node('state', { kind, text: message || '' })); },
    ...extra,
  });
  vm.runInContext(source, context);
  vm.runInContext(read('rules.js'), context);
  vm.runInContext(read('predefined_catalog.js'), context);
  return context;
}

test('a rule that asks for sign-in reads the same as on Internet Access', () => {
  const c = load('ja');
  assert.equal(c.epDecisionLabel('require_reauthentication'), '本人確認');
  assert.equal(c.epDecisionLabel('authenticate'), '本人確認');
});

test('the policy check identifies the unselected operator view in both languages', () => {
  for (const [lang, note] of [['ja', '自社のルールと、すべてのテナントに共通のルール'], ['en', 'your organization’s rules and shared rules']]) {
    for (const deployment of [true, false]) {
      const c = load(lang, { answeringForTheDeployment: () => deployment, apiFetch: async () => ({ ok: false }) });
      const content = new Node('div');
      c.renderEffectivePolicyView(content);
      assert.equal(content.textContent.includes(note), deployment);
    }
  }
});

test('a rule is named as it was named on Internet Access, and its id stays in the tooltip', () => {
  const c = load('ja');
  const names = { 'rule-12': '経理の共有フォルダ', 'rule-13': '' };
  const compiled = { policy_id: 'rule-egress-rule-12-0-sni', name: 'Authored egress rule rule-12', source: 'authored' };
  assert.equal(c.epRuleHeading(compiled, names), '経理の共有フォルダ');
  assert.equal(c.epRuleHeading({ ...compiled, name: 'Authored egress rule rule-13' }, names), '（名前のないルール）');
  assert.equal(c.epRuleHeading(compiled, null), 'ルール rule-12', 'without the names the rule keeps its handle');
  const builtIn = { policy_id: 'pol_starting_allow_https', name: 'Allow HTTPS — the rule to narrow first', source: 'built_in' };
  assert.equal(c.epRuleHeading(builtIn, names), 'HTTPS を許可（まず絞り込むべきルール）');
  const cell = c.epPolicyCell(compiled, names);
  assert.equal(cell.attrs.title, 'rule-12');
  assert.ok(!cell.textContent.includes('rule-12'));
});

test('one rule is one row: its winning policy and its twin are folded together', () => {
  const c = load('en');
  const rows = c.epGroupByRule([
    { source: 'authored', priority: 100, decision: 'deny', name: 'Authored egress rule rule-12', policy_id: 'rule-egress-rule-12-0-fqdn', matched: true, winner: true, status: 'active' },
    { source: 'authored', priority: 100, decision: 'deny', name: 'Authored egress rule rule-12', policy_id: 'rule-egress-rule-12-0-sni', matched: true, shadowed: true, status: 'active' },
    { source: 'built_in', priority: 1000, decision: 'allow', name: 'Allow outbound internet — the floor, narrow above it', policy_id: 'pol_starting_allow_egress', matched: true, shadowed: true, status: 'active' },
  ]);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].winner, true);
  assert.equal(rows[0].shadowed, false);
  assert.equal(rows[1].shadowed, true);
});

test('the result names the deciding rule and shows no English note from the API', () => {
  const c = load('ja');
  const result = new Node('div');
  c.renderEffectivePolicyResult(result, {
    destination: 'files.example.com', final_decision: 'require_reauthentication', winner_policy_id: 'rule-egress-rule-12-0-fqdn',
    inspection: { decision: 'inspect', source: 'decrypt_allowlist' },
    note: "Two layers: 'trace'/'final_decision' is the policy basis",
    trace: [
      { source: 'authored', priority: 100, decision: 'require_reauthentication', name: 'Authored egress rule rule-12', policy_id: 'rule-egress-rule-12-0-fqdn', matched: true, winner: true, status: 'active' },
      { source: 'authored', priority: 100, decision: 'require_reauthentication', name: 'Authored egress rule rule-12', policy_id: 'rule-egress-rule-12-0-sni', matched: true, shadowed: true, status: 'active' },
    ],
  }, { 'rule-12': '経理の共有フォルダ' });
  const text = result.textContent;
  assert.ok(text.includes('経理の共有フォルダ'));
  assert.ok(text.includes('傍受するものの一覧'));
  assert.ok(!/rule-egress|decrypt_allowlist|Two layers|不採用|再度の本人確認/.test(text), text);
  assert.equal(all(result).filter((n) => n.tag === 'tr').length, 2, 'a header and one rule');
});

test('the inspection reason is said in words, the matched built-in group by its name', () => {
  const c = load('ja');
  assert.equal(c.epInspectionSourceText({ source: 'bypass_default' }), '傍受するものの一覧にないため');
  assert.equal(c.epInspectionSourceText({ source: 'known_bypass', detail: 'apple_push' }), '傍受しない通信の一覧（Apple のプッシュ通知（APNs））');
});

async function referenceList(permissions, post) {
  const toasts = [];
  const c = load('ja', {
    idpSession: { permissions }, uiToast: (text, kind) => toasts.push({ text, kind }), uiConfirm: async () => true,
    apiFetch: async (method, path) => {
      if (method === 'POST') return post;
      if (path === '/admin/effective-policies') return { ok: true, status: 200, body: { note: 'Every policy the engine evaluates', policies: [
        { policy_id: 'pol_a', name: 'Allow HTTPS — the rule to narrow first', priority: 100, decision: 'allow', status: 'active', source: 'built_in' },
        { policy_id: 'pol_b', name: 'Allow outbound internet — the floor, narrow above it', priority: 1000, decision: 'allow', status: 'active', source: 'built_in' },
        { policy_id: 'rule-egress-rule-12-0-fqdn', name: 'Authored egress rule rule-12', priority: 100, decision: 'deny', status: 'active', source: 'authored' },
        { policy_id: 'rule-egress-rule-12-0-sni', name: 'Authored egress rule rule-12', priority: 100, decision: 'deny', status: 'active', source: 'authored' },
      ] } };
      return { ok: false, status: 404, body: null };
    },
  });
  const wrap = new Node('div');
  await c.renderAllPolicies(wrap, Promise.resolve({ 'rule-12': '経理の共有フォルダ' }));
  return { wrap, toasts, buttons: all(wrap).filter((n) => n.tag === 'button') };
}

test('a reader who may not change rules is not offered the switch', async () => {
  const { wrap, buttons } = await referenceList(['admin.policy.read']);
  assert.equal(buttons.length, 0);
  const text = wrap.textContent;
  assert.ok(text.includes('経理の共有フォルダ'));
  assert.ok(text.includes('（「インターネットアクセス」で切り替えます）'));
  assert.ok(!/コネクター経由のアクセス|パターン|Every policy the engine/.test(text), text);
});

test('a refused switch says why in the reader\'s words', async () => {
  const { buttons, toasts } = await referenceList(['admin.policy.read', 'admin.policy.write'], { ok: false, status: 403, body: { error: 'admin permission admin.policy.write is required' } });
  assert.equal(buttons.length, 2);
  await buttons[0].events.click();
  assert.deepEqual(toasts.map((t) => t.text), ['変更できませんでした。ルールを変更する権限がありません。']);
});

test('All policies and the result table call the same column Rule, in both languages', async () => {
  for (const [lang, word, other] of [['en', 'Rule', 'Policy'], ['ja', 'ルール', 'ポリシー']]) {
    const c = load(lang, { idpSession: { permissions: ['admin.policy.read'] }, uiToast() {}, uiConfirm: async () => true,
      apiFetch: async (method, path) => path === '/admin/effective-policies'
        ? { ok: true, status: 200, body: { policies: [{ policy_id: 'pol_a', name: 'A', priority: 100, decision: 'allow', status: 'active', source: 'built_in' }] } }
        : { ok: false, status: 404, body: null } });
    const wrap = new Node('div');
    await c.renderAllPolicies(wrap, Promise.resolve({}));
    const heads = all(wrap).filter((n) => n.tag === 'th').map((n) => n.textContent);
    assert.ok(heads.includes(word), heads.join(','));
    assert.ok(!heads.includes(other), heads.join(','));
  }
});
