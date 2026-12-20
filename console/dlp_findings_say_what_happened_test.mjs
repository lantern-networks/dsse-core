// DLP Findings: the empty list told the reader to "enable DLP on an Internet Access rule (observe or block)", a
// control that does not exist: a rule selects a DLP policy. And a finding caught by a policy that has since been
// deleted showed the policy's raw ID ("policy: dlpp_…" or a rule's "rule-egress-…"); it now says the policy was
// deleted, with the ID kept as a tooltip.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('./dlpfindings.js', import.meta.url), 'utf8');
const summary = (n) => ({ total: n, returned: n, blocked: 0, by_identifier: n ? { email: n } : {}, by_action: n ? { observe: n } : {}, by_destination: {} });

async function render(lang, findings, policies, counts = summary(findings.length)) {
  const empty = [], tables = [];
  const el = (tag, props = {}, children = []) => {
    const n = { tag, props, children: [].concat(children), isConnected: true, appendChild(x) { this.children.push(x); } };
    Object.defineProperty(n, 'innerHTML', { set() { this.children = []; } });
    return n;
  };
  const ctx = vm.createContext({
    el, bl: (x) => x[lang], operateTenant: '', uiBadge: (text) => ({ text }), uiState() {}, window: { dsseFormatTime: (s) => s },
    emptyBox: (text) => { empty.push(text); return { text }; }, simpleTable: (headers, rows) => { tables.push({ headers, rows }); return {}; },
    freshRender: () => () => true,
    apiFetch: async (_m, path) => {
      if (path === '/admin/tenant') return { ok: true, status: 200, body: { tenant_id: 'own' } };
      if (path === '/admin/dlp-policies') return { ok: true, status: 200, body: { policies } };
      return { ok: true, status: 200, body: { schema_version: 'admin_dlp_findings.v1', tenant_id: 'own', no_secret_attestation: true, findings, summary: counts } };
    },
  });
  vm.runInContext(source, ctx);
  const page = el('div');
  await ctx.renderDLPFindingsView(page);
  return { empty, tables, page };
}

test('the empty list points at the control that exists: a rule selecting a DLP policy', async () => {
  const en = await render('en', [], []);
  assert.equal(en.empty[0], 'No DLP detections yet. Detections appear here once an Internet Access rule selects a DLP policy and an upload contains what the policy detects.');
  const ja = await render('ja', [], []);
  assert.equal(ja.empty[0], 'DLP の検出結果はまだありません。「インターネットアクセス」のルールで DLP ポリシーを選ぶと、そのポリシーで検出したものがここに表示されます。');
  assert.doesNotMatch(ja.empty[0], /観測またはブロック/);
});

test('a finding names its policy, or says the policy was deleted, never its raw ID', async () => {
  const row = (id, rule) => ({ id, timestamp: '2026-12-01T00:00:00Z', action: 'observe', identifier_types: ['email'], destination: 'x.example', rule_id: rule });
  const view = await render('ja', [row('e1', 'dlpp_live'), row('e2', 'dlpp_gone'), row('e3', 'rule-egress-12')],
    [{ id: 'dlpp_live', tenant_id: 'own', name: '個人情報の送信' }]);
  const cells = view.tables[0].rows.map((r) => r[2].children[1].props);
  assert.deepEqual(cells.map((c) => c.text), ['ポリシー：個人情報の送信', 'ポリシー：削除済み', 'ポリシー：削除済み']);
  assert.deepEqual(cells.map((c) => c.title), ['dlpp_live', 'dlpp_gone', 'rule-egress-12']);
});

test('a warn finding describes the audit outcome in both languages', async () => {
  const finding = { id: 'warning', timestamp: '2026-12-12T00:00:00Z', action: 'warn', identifier_types: ['email'] };
  for (const [lang, label] of [['en', 'Warning recorded'], ['ja', '警告を記録']]) {
    const view = await render(lang, [finding], []);
    const actionCell = view.tables[0].rows[0][2];
    const badge = actionCell.children[0].children[0];
    assert.equal(badge.text, label);
  }
});

// The 401 action is a block that answers HTTP 401: signing in does not clear it, so no screen names it as a
// verification. The option, the finding's badge, the summary and the inspection log all use the one verb, "stop".
test('the DLP 401 action is a stopped upload in policy, findings and inspection logs, never a verification', async () => {
  const finding = { id: 'refused', timestamp: '2026-12-12T00:00:00Z', action: 'authenticate', identifier_types: ['email'] };
  for (const [lang, option, result, count] of [
    ['en', 'Stop upload (HTTP 401)', 'Upload stopped (401)', /1 blocked · 3 uploads stopped \(401\)/],
    ['ja', '送信を止める（HTTP 401）', '送信を止めた（401）', /（ブロック1件、送信を止めた3件）/],
  ]) {
    const counts = { ...summary(1), total: 4, blocked: 1, by_action: { block: 1, authenticate: 3 } };
    const view = await render(lang, [finding], [], counts);
    const toolbar = view.page.children[1].children[0];
    assert.match(toolbar.children[0].props.text, count);
    assert.equal(view.tables[0].rows[0][2].children[0].children[0].text, result);
    const ctx = vm.createContext({ bl: text => text[lang] });
    for (const file of ['./dlppolicies.js', './logsaudit.js']) {
      vm.runInContext(readFileSync(new URL(file, import.meta.url), 'utf8'), ctx);
    }
    assert.equal(ctx.dlpActionLabel('authenticate'), option);
    assert.equal(vm.runInContext('laWord(_LA_DLP_ACTION, "authenticate")', ctx), result);
    for (const said of [option, result, toolbar.children[0].props.text]) assert.doesNotMatch(said, /verif|本人確認|sign[- ]?in|サインイン/i);
  }
  for (const file of ['./dlppolicies.js', './dlpfindings.js', './logsaudit.js']) {
    const source = readFileSync(new URL(file, import.meta.url), 'utf8');
    assert.doesNotMatch(source, /401・本人確認|verification required, HTTP 401|送信停止（401）/, file + ' still names the 401 action as a verification');
  }
});
