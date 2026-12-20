import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

// Found writing the Overview help (0.5.2): the dashboard showed stored codes (human, ssh, no_policy_match,
// rule-egress-rule-12-0-sni, human_seat), a decisions line that was drawn rather than measured, placeholders
// that never filled ("not yet reported", "pending metric", a rules column that read "—" on every row), a
// Policies tile that counted each rule once per destination, and five blank tiles when one read was refused.
const read = (name) => readFileSync(new URL('./' + name, import.meta.url), 'utf8');
const overview = read('overview.js');
const fleet = read('fleetstatus.js');

class Node {
  constructor(tag, attrs = {}, children = []) {
    this.tag = tag; this.attrs = attrs; this.children = []; this.style = {};
    this.text = attrs.text || '';
    for (const c of [children].flat(Infinity)) if (c != null) this.appendChild(c);
  }
  appendChild(c) { this.children.push(c); return c; }
  setAttribute(k, v) { this.attrs[k] = v; }
  addEventListener() {}
  querySelector() { return { style: {}, addEventListener() {} }; }
  set innerHTML(_) { this.children = []; this.text = ''; }
  get textContent() { return this.text + this.children.map((c) => typeof c === 'string' ? c : c.textContent).join(' '); }
}
const all = (n) => [n, ...(n.children || []).filter((c) => typeof c === 'object').flatMap(all)];

function load(lang, answers, extra = {}) {
  const el = (tag, attrs, children) => new Node(tag, attrs || {}, children);
  const context = vm.createContext({
    el, bl: (o) => (o && (o[lang] || o.en)) || '', document: { createTextNode: (t) => t, createElementNS: (_, tag) => new Node(tag) },
    uiBadge: (text, kind) => new Node('badge', { text, kind }), uiCoverageNote: () => null,
    byDeviceIdentity: () => ({}), deviceKey: (v) => v, renderGroup() {},
    apiFetch: async (method, path) => {
      for (const [prefix, answer] of Object.entries(answers)) if (path.startsWith(prefix)) return answer;
      return { ok: false, status: 404, body: null };
    },
    ...extra,
  });
  vm.runInContext(overview, context);
  vm.runInContext(fleet, context);
  return context;
}

const state = {
  ok: true, status: 200, body: {
    counts: { policies: 5, applications: 9 },
    policies: [
      { id: 'pol_starting_allow_https', name: 'Allow HTTPS — the rule to narrow first' },
      { id: 'rule-egress-rule-12-0-fqdn', name: 'Authored egress rule rule-12' },
      { id: 'rule-egress-rule-12-0-sni', name: 'Authored egress rule rule-12' },
      { id: 'rule-egress-rule-12-1-fqdn', name: 'Authored egress rule rule-12' },
      { id: 'rule-egress-rule-12-1-sni', name: 'Authored egress rule rule-12' },
    ],
  },
};

test('the Policies tile counts a rule once, however many destinations it has', () => {
  const c = load('en', {});
  assert.equal(c.ovRuleCount(state.body), 2);
  assert.equal(c.ovRuleCount({ counts: { policies: null }, policies: [] }), null, 'a node that enforces nothing has no count');
});

test('a refused read blanks only its own tile, and no line is drawn under the decisions', async () => {
  const c = load('en', {
    '/admin/state': state,
    '/admin/connectors': { ok: true, status: 200, body: { connectors: [{ id: 'c1', online: true }] } },
    '/admin/ai-ops/access-trends': { ok: false, status: 403, body: { error: 'admin permission admin.ai.read is required' } },
    '/admin/enrolled-devices': { ok: true, status: 200, body: { devices: [{ identity: 'd1', enabled: true }] } },
  });
  const host = new Node('div');
  await c.ovLoadTiles(host);
  const tiles = host.children.map((t) => t.textContent);
  assert.equal(tiles.length, 5);
  assert.match(tiles[0], /Devices 1/);
  assert.match(tiles[1], /Connectors 1/);
  assert.match(tiles[2], /Policies 2/);
  assert.doesNotMatch(tiles[2], /apps/, 'route profiles are not the apps on Applications');
  assert.match(tiles[3], /—.*not readable here/);
  assert.match(tiles[4], /—.*not readable here/);
  assert.ok(!all(host).some((n) => n.tag === 'svg' || n.tag === 'polyline'), 'no drawn line');
});

test('who acted, over what, and why a connection was denied are said in words', async () => {
  const c = load('ja', {
    '/admin/ai-ops/access-trends': { ok: true, status: 200, body: {
      window_decisions: 10, by_decision: { allow: 6, deny: 4 }, deny_count: 4,
      by_actor_type: { human: 7, nhi: 2, unknown: 1 }, by_service_family: { https: 8, ssh: 1, smb: 1 },
      top_deny_reason_codes: [{ key: 'no_policy_match', count: 3 }, { key: 'brand_new_code', count: 1 }],
      top_denied_policies: [{ key: 'rule-egress-rule-12-0-fqdn', count: 2 }, { key: 'rule-egress-rule-12-0-sni', count: 1 }, { key: 'east_west_policy', count: 1 }],
    } },
    '/admin/rules': { ok: true, status: 200, body: [{ id: 'rule-12', name: '経理の共有フォルダ' }] },
    '/admin/state': state,
  }, { _LA_REASON: { no_policy_match: { en: 'No policy matched (default deny)', ja: '一致するルールなし（既定で拒否）' } } });
  const mix = new Node('div'), deny = new Node('div');
  await c.ovLoadDecisions(mix, () => {}, deny);
  const text = mix.textContent + ' ' + deny.textContent;
  for (const words of ['ユーザー', 'サービスアカウント', '不明', 'HTTPS', 'SSH', 'ファイル共有（SMB）', '一致するルールなし（既定で拒否）', 'そのほかの理由', '経理の共有フォルダ · 3', '「コネクター経由のアクセス」のルール']) {
    assert.ok(text.includes(words), words);
  }
  for (const code of ['human', 'nhi', 'unknown', 'smb', 'no_policy_match', 'brand_new_code', 'rule-egress', 'east_west_policy']) {
    assert.ok(!text.includes(code), code + ' is shown');
  }
  const badge = all(deny).find((n) => n.tag === 'span' && /経理の共有フォルダ/.test(n.text));
  assert.equal(badge.attrs.title, 'rule-egress-rule-12-0-fqdn, rule-egress-rule-12-0-sni', 'the ids stay in the tooltip');
});

test('the usage meters and the operating systems are named in the reader\'s language', () => {
  const c = load('ja', {});
  assert.equal(c.ovMeterText('human_seat'), 'ユーザーのシート');
  assert.equal(c.ovMeterText('decision'), 'アクセスの判定');
  assert.equal(c.ovMeterText('something_new'), 'そのほかの利用量');
  assert.equal(c.ovUsageFigure(3, 10, 'seat'), '3 / 10');
  assert.equal(c.ovUsageFigure(1200, 0, 'decision'), '1.2k件');
  assert.equal(c.ovUsageFigure(2, 0, 'widgets'), '2');
  assert.equal(c.ovPlatformText('Unknown'), '報告なし');
  assert.equal(c.ovPlatformText('Other'), 'その他');
  assert.equal(c.ovPlatformText('macOS'), 'macOS');
  const en = load('en', {});
  assert.equal(en.ovUsageFigure(3, 10, 'seat'), '3 / 10 seats');
});

test('the connectors panel names connectors and makes no promise about figures nobody measures', async () => {
  const c = load('ja', {
    '/admin/state': state,
    '/admin/connectors': { ok: true, status: 200, body: { connectors: [{ id: 'conn-7f3a', name: '本社', online: true, last_heartbeat_at: '' }] } },
    '/admin/ai-usage-report': { ok: false, status: 403, body: {} },
    '/admin/ai-ops/access-trends': { ok: true, status: 200, body: { window_decisions: 4 } },
  });
  const host = new Node('div');
  await c.ovLoadEdge(host, () => {});
  const text = host.textContent;
  assert.ok(text.includes('本社'));
  assert.ok(!text.includes('conn-7f3a'), 'the id is a tooltip');
  assert.ok(text.includes('最終応答'), 'the word Sites uses');
  assert.ok(!text.includes('未計測') && !text.includes('送受信の総量'), 'no placeholder for an unmeasured total');
  assert.ok(text.includes('4'), 'decisions still shown when the AI report is refused');
});

test('the regions panel does not promise a reachability report', () => {
  assert.doesNotMatch(overview, /reachability not yet reported|到達性は、まだ報告されていません/);
  assert.doesNotMatch(overview, /問題のあるものから先に表示します/);
});

test('the Edges-by-region table shows a rules column only when the server reports a count', async () => {
  const c = load('ja', {});
  const heads = async (edges) => {
    const host = new Node('div');
    await c.ovLoadEdgesByRegion(host, () => {}, Promise.resolve({ ok: true, status: 200, body: { edges, fleet_view_formed: true } }));
    return all(host).filter((n) => n.tag === 'th').map((n) => n.text);
  };
  assert.deepEqual(await heads([{ region_id: 'tokyo', status: 'current' }]), ['設定', '台数']);
  assert.deepEqual(await heads([{ region_id: 'tokyo', status: 'current', rule_count: 7 }]), ['設定', '台数', '有効なルール']);
});
