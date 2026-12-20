// Policy decision check: each row says where its rule came from — written on Internet Access, made by Inspection
// Settings, added from Sites to Bypass, built in, or added through the API — and links to the screen that holds it,
// opening the rule's editor there for a reader who may change it (0.5.2).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const read = (name) => readFileSync(new URL('./' + name, import.meta.url), 'utf8');

class Node {
  constructor(tag, attrs = {}, children = []) {
    this.tag = tag; this.attrs = attrs; this.children = []; this.style = {}; this.events = {};
    this.text = attrs.text || '';
    if (attrs.onClick) this.events.click = attrs.onClick;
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
  vm.runInContext(read('effective_policy.js'), context);
  vm.runInContext(read('rules.js'), context);
  vm.runInContext(read('predefined_catalog.js'), context);
  return context;
}

const names = { 'rule-12': '経理の共有フォルダ', 'rule-30': 'Bypass: slack_media', 'rule-31': 'Bypass: something' };
const rows = [
  { source: 'authored', priority: 100, decision: 'deny', name: 'Authored egress rule rule-12', policy_id: 'rule-egress-rule-12-0-fqdn', matched: true, winner: true, status: 'active' },
  { source: 'authored', priority: 900000, decision: 'allow', name: 'Authored egress rule rule-30', policy_id: 'rule-egress-rule-30-0-fqdn', matched: true, shadowed: true, status: 'active' },
  { source: 'authored', priority: 500, decision: 'allow', name: 'Authored egress rule rule-31', policy_id: 'rule-egress-rule-31-0-fqdn', matched: true, shadowed: true, status: 'active' },
  { source: 'authored', priority: 900000, decision: 'allow', name: 'Authored egress rule certpin-rule-ab12', policy_id: 'rule-egress-certpin-rule-ab12-0-sni', matched: true, shadowed: true, status: 'active' },
  { source: 'authored', priority: 200, decision: 'allow', name: 'Allow partner API', policy_id: 'pol_partner', matched: true, shadowed: true, status: 'active' },
  { source: 'built_in', priority: 1000, decision: 'allow', name: 'Allow outbound internet — the floor, narrow above it', policy_id: 'pol_starting_allow_egress', matched: true, shadowed: true, status: 'active' },
];

test('each rule is said to come from the screen that made it', () => {
  const c = load('ja');
  assert.deepEqual(rows.map((r) => c.epRuleOrigin(r, names)).map((o) => [o.kind, o.plane, o.ruleID]).map((x) => x.join(' ')), [
    'internet_access egress rule-12',
    'inspection_settings egress rule-30',
    'internet_access egress rule-31',
    'sites_to_bypass egress certpin-rule-ab12',
    'api  ',
    'built_in egress ',
  ]);
  const ew = c.epRuleOrigin({ source: 'authored', name: 'Authored east-west rule rule-7' }, {});
  assert.deepEqual([ew.kind, ew.plane, ew.ruleID], ['connector_access', 'east_west', 'rule-7']);
});

test('the result names each row\'s origin and links to the screen that holds the rule', () => {
  const opened = [];
  const c = load('ja');
  c.rulesOpen = (plane, id) => opened.push(plane + ' ' + id);
  const result = new Node('div');
  c.renderEffectivePolicyResult(result, { destination: 'files.example.com', final_decision: 'deny', winner_policy_id: 'rule-egress-rule-12-0-fqdn',
    inspection: { decision: 'inspect', source: 'default_decrypt_all' }, trace: rows }, names);
  const trs = all(result).filter((n) => n.tag === 'tr').slice(1);
  const origin = trs.map((tr) => all(tr).find((n) => n.tag === 'badge').text);
  assert.deepEqual(origin, ['作成したルール', '「傍受の設定」で作成', '作成したルール', '「傍受しないサイト」で登録', 'API で追加', '組み込み']);
  const links = trs.map((tr) => all(tr).find((n) => n.tag === 'a'));
  assert.equal(links[4], undefined, 'a policy added through the API is held by no screen');
  for (const a of links.filter(Boolean)) assert.equal(a.text, '「インターネットアクセス」を開く');
  for (const a of links.filter(Boolean)) a.events.click({ preventDefault() {} });
  assert.deepEqual(opened, ['egress rule-12', 'egress rule-30', 'egress rule-31', 'egress ', 'egress '],
    'a rule written or made opens its editor; a site\'s rule and a built-in rule open the list');
});

test('the reference list links each rule the same way', async () => {
  const c = load('en', { idpSession: { permissions: ['admin.policy.read'] }, uiToast() {}, uiConfirm: async () => true,
    apiFetch: async (method, path) => path === '/admin/effective-policies'
      ? { ok: true, status: 200, body: { policies: rows.map(({ matched, winner, shadowed, ...p }) => p) } }
      : { ok: false, status: 404, body: null } });
  const wrap = new Node('div');
  await c.renderAllPolicies(wrap, Promise.resolve(names));
  const text = wrap.textContent;
  for (const words of ['Your rule', 'Made by Inspection Settings', 'Added from Sites to Bypass', 'Added through the API', 'Built-in']) assert.ok(text.includes(words), words);
  assert.equal(all(wrap).filter((n) => n.tag === 'a' && n.text === 'Open Internet Access').length, 5);
});

test('Internet Access opens the rule it was asked for, for a reader who may change rules', async () => {
  for (const [permissions, opens] of [[['admin.policy.read', 'admin.policy.write'], true], [['admin.policy.read'], false]]) {
    const edited = [], shown = [];
    const c = load('en', {
      idpSession: { permissions }, uiToast() {}, document: { createTextNode: (t) => t },
      renderGroup: (id) => shown.push(id),
      apiFetch: async (method, path) => {
        if (path.startsWith('/admin/assets/')) return { ok: true, status: 200, body: [] };
        if (path === '/admin/egress-effective-rules') return { ok: true, status: 200, body: { rules: [
          { kind: 'authored', rule: { id: 'rule-12', tenant_id: 't1', name: 'Finance', priority: 100, source: ['*'], destination: ['*'], action: { access: 'deny' }, status: 'active' } },
        ] } };
        return { ok: false, status: 404, body: null };
      },
      freshRender: () => () => true,
    });
    c.openRuleEditor = (plane, direction, onSaved, rule) => edited.push(plane + ' ' + rule.id);
    c.ruleTable = () => new Node('table');
    c.authoredRow = () => new Node('tr');
    c.rulesOpen('egress', 'rule-12');
    assert.deepEqual(shown, ['egress-rules']);
    await c.renderRuleList(new Node('div'), 'egress', '');
    assert.deepEqual(edited, opens ? ['egress rule-12'] : []);
    await c.renderRuleList(new Node('div'), 'egress', '');
    assert.equal(edited.length, opens ? 1 : 0, 'asked once: a later visit does not open it again');
  }
});
