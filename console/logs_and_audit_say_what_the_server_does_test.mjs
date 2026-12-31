// Logs & Audit says what the server does, in the reader's words: no control the server always refuses, no filter
// that matches nothing, days in the tenant's calendar, and statuses, modes and refusals without internal codes.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
// The page-by-page read of the People directory is app.js's own.
const appSource = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
const readPeople = appSource.slice(appSource.indexOf('async function readPeopleDirectory('), appSource.indexOf('// tenantOverride names the organization'));


const source = readFileSync(new URL('./logsaudit.js', import.meta.url), 'utf8');
const allNodes = root => [root, ...(root.children || []).filter(x => x && typeof x === 'object').flatMap(allNodes)];
function harness(extra = {}, lang = 'en') {
  const nodes = [], fields = {}, toasts = [], states = [], calls = [];
  const el = (tag, props = {}, children = []) => {
    const n = {tag, ...props, style: {}, children: (Array.isArray(children) ? children : [children]).filter(x => x != null), handlers: {},
      appendChild(x) { this.children.push(x); }, addEventListener(k, f) { this.handlers[k] = f; }, querySelector() { return this; }};
    Object.defineProperty(n, 'innerHTML', {set() { this.children = []; }});
    Object.defineProperty(n, 'textContent', {get() { return this.text || ''; }, set(v) { this.text = v; }});
    nodes.push(n); return n;
  };
  const c = vm.createContext({el, bl: v => v[lang], URLSearchParams, window: {dsseFormatTime: v => 'formatted ' + v},
    uiField: spec => { const f = {el: el(spec.type === 'select' ? 'select' : 'input'), value: spec.value, options: spec.options, get() { return this.value; }}; fields[spec.name] = f; return f; },
    uiBadge: (label, kind) => ({tag: 'badge', label, kind}), uiToast: (...a) => toasts.push(a), uiState: (...a) => states.push(a),
    uiConfirm: async () => true, freshRender: () => () => true, simpleTable: (headers, rows) => ({tag: 'table', headers, rows}), emptyBox: t => ({tag: 'empty', text: t}),
    apiFetch: async (...a) => { calls.push(a); return {ok: false, status: 500}; }, ...extra});
  vm.runInContext(readPeople, c);
  vm.runInContext(source, c);
  const host = el('div');
  return {c, nodes, fields, toasts, states, calls, host, el};
}
const operator = {answeringForTheDeployment: () => true, idpSession: {auth_method: 'admin_session', permissions: ['*']}};
const tenantAdmin = {answeringForTheDeployment: () => false, idpSession: {auth_method: 'admin_session', tenant_id: 'tenant_a', permissions: ['admin.logs.read', 'admin.retention.read', 'admin.retention.write', 'admin.export.cancel']}};
const analyst = {answeringForTheDeployment: () => false, idpSession: {auth_method: 'admin_session', permissions: ['admin.logs.read', 'admin.export.create', 'admin.export.read', 'admin.export.cancel']}};
const auditor = {answeringForTheDeployment: () => false, idpSession: {auth_method: 'admin_session', permissions: ['admin.logs.read', 'admin.export.create', 'admin.export.read']}};

test('the admin log offers no User filter, which matched nothing there; access decisions keep it', () => {
  for (const [stream, want] of [['audit', false], ['access', true], ['inspection_events', true]]) {
    const h = harness();
    vm.runInContext('_laStream=' + JSON.stringify(stream), h.c);
    h.c.laFilterBar(h.el('div'), h.el('div'), h.el('div'));
    assert.equal(Boolean(h.fields.user_id), want, stream);
    assert.ok(h.fields.q, stream);
  }
});

test('the log date filter is the tenant\'s day, not the browser\'s', () => {
  const saved = process.env.TZ;
  try {
    process.env.TZ = 'America/Los_Angeles';
    const h = harness({window: {dsseTenantTimezone: 'Asia/Tokyo', dsseFormatTime: v => v}});
    let loads = 0; h.c.laLoadStream = () => loads++;
    vm.runInContext('_laStream="access"', h.c);
    const filterHost = h.el('div'); h.c.laFilterBar(filterHost, h.el('div'), h.el('div'));
    h.fields.from.value = '2026-09-14'; h.fields.to.value = '2026-09-14';
    allNodes(filterHost).find(n => n.text === 'Apply').onClick();
    const f = vm.runInContext('_laFilters', h.c);
    assert.equal(f.from, '2026-09-13T15:00:00.000Z');
    assert.equal(f.to, '2026-09-14T14:59:59.999Z');
    assert.equal(loads, 1);
  } finally { if (saved === undefined) delete process.env.TZ; else process.env.TZ = saved; }
});

test('the read-only roles see the volume estimate without retention controls the server refuses them', async () => {
  for (const [who, session, want] of [['analyst', analyst, []], ['tenant administrator', tenantAdmin, ['hold', 'chain', 'retention', 'delete']]]) {
    const h = harness({...session, apiFetch: async () => ({ok: true, body: {total_matches: 3, identities: []}})});
    const seen = [];
    vm.runInContext('laLegalHold=()=>seen.push("hold");laAuditChain=()=>seen.push("chain");laRetentionConfig=()=>seen.push("retention");laManualHotLogDelete=()=>seen.push("delete");', Object.assign(h.c, {seen}));
    await h.c.laVolume(h.host);
    assert.deepEqual(Array.from(seen), want, who);
    assert.ok(h.nodes.some(n => n.text === 'Access decisions / 24h'), who);
  }
});

test('retention is shown to a tenant without a Save the server refuses, and the operator is told it reaches every tenant', async () => {
  const response = {ok: true, body: {archive_enabled: true, overrides_days: {audit: 30, config_generations: 7}}};
  const tenant = harness({...tenantAdmin, apiFetch: async () => response});
  await tenant.c.laRetentionConfig(tenant.host);
  assert.equal(tenant.nodes.filter(n => n.tag === 'button').length, 0);
  assert.equal(tenant.fields.d, undefined);
  assert.ok(tenant.nodes.some(n => n.text === 'Retention is set once for every tenant of this deployment, and the operator changes it.'));
  assert.ok(tenant.nodes.some(n => n.text === 'Admin audit = 30d' && n.title === 'audit'));
  assert.ok(tenant.nodes.some(n => n.text === 'config_generations = 7d'));
  const op = harness({...operator, apiFetch: async () => response});
  await op.c.laRetentionConfig(op.host);
  assert.deepEqual(op.nodes.filter(n => n.tag === 'button').map(n => n.text), ['Save', 'Reset to default']);
  assert.ok(op.nodes.some(n => n.text === 'These periods apply to the logs of every tenant of this deployment.'));
  const ja = harness({...tenantAdmin, apiFetch: async () => response}, 'ja');
  await ja.c.laRetentionConfig(ja.host);
  assert.ok(ja.nodes.some(n => n.text === '管理操作：30日'));
  assert.ok(ja.nodes.some(n => n.text === '保持期間は配備のすべてのテナントに共通の設定で、オペレーターが変更します。'));
});

test('a refused retention read reads in Japanese, without "Error:", the permission or a status code', async () => {
  const h = harness({...tenantAdmin, apiFetch: async () => ({ok: false, status: 403, body: {error: 'admin permission admin.retention.read is required'}})}, 'ja');
  await h.c.laRetentionConfig(h.host);
  assert.equal(h.states[0][2], '保持期間の設定を読み込めませんでした。この操作をする権限がありません。');
  const en = harness({...tenantAdmin, apiFetch: async () => ({ok: false, status: 403, body: {error: 'admin permission admin.retention.read is required'}})});
  await en.c.laRetentionConfig(en.host);
  assert.match(en.states[0][2], /^The retention settings could not be read\. Your role does not allow this\. \(admin permission/);
});

test('verifying the audit chain without an external archive says so instead of an error', async () => {
  for (const lang of ['en', 'ja']) {
    const h = harness({apiFetch: async () => ({ok: false, status: 503, body: {error: 'no cold archive configured'}})}, lang);
    h.c.laAuditChain(h.host);
    await h.nodes.find(n => n.tag === 'button').handlers.click();
    assert.equal(h.toasts.length, 0);
    const text = h.nodes.map(n => n.text || n.label || '').join(' ');
    assert.match(text, lang === 'en' ? /No external archive is configured, so there are no segments to verify/ : /外部アーカイブが設定されていないため、検証するセグメントはありません/);
  }
  const broken = harness({apiFetch: async () => ({ok: false, status: 502, body: {error: 'verify audit chain: read failed'}})}, 'ja');
  broken.c.laAuditChain(broken.host);
  await broken.nodes.find(n => n.tag === 'button').handlers.click();
  assert.equal(broken.toasts[0][0], '監査記録を検証できませんでした。サーバーが一時的に応答できませんでした。しばらくしてから、もう一度試してください。');
});

test('manual deletion under a legal hold is refused by name before anything is sent', async () => {
  const h = harness({operateTenant: 'tenant_a', apiFetch: async (method, path) => {
    h.calls.push([method, path]);
    if (path === '/admin/legal-hold') return {ok: true, body: {tenant_held: true, archive_enabled: true}};
    return {ok: true, body: {jobs: []}};
  }});
  h.c.laManualHotLogDelete(h.host);
  h.fields.before.value = '2026-10-19';
  await h.nodes.find(n => n.text === 'Preview rows').handlers.click();
  assert.equal(h.calls.filter(c => c[0] === 'POST').length, 0);
  assert.equal(h.toasts[0][0], 'This tenant is under a legal hold, so its logs cannot be deleted.');
  assert.ok(h.nodes.some(n => /Rows already in the external archive are untouched/.test(String(n.text))));
  assert.ok(!h.nodes.some(n => /S3/.test(String(n.text))));
});

test('an auditor is not offered Cancel on an export; statuses, streams and details read in Japanese', async () => {
  const jobs = [{id: 'j1', stream: 'audit', format: 'ndjson', status: 'queued'}, {id: 'j2', stream: 'access', format: 'ndjson', status: 'running'}];
  for (const [session, cancels] of [[auditor, 0], [analyst, 2]]) {
    const h = harness({...session, apiFetch: async () => ({ok: true, body: {jobs}})});
    await h.c.laExports(h.host);
    assert.equal(h.nodes.filter(n => n.text === 'Cancel').length, cancels);
  }
  const ja = harness({...analyst, apiFetch: async () => ({ok: true, body: {jobs}})}, 'ja');
  await ja.c.laExports(ja.host);
  const table = ja.host.children.find(n => n.tag === 'table');
  assert.deepEqual(table.rows.map(r => r[2].label), ['待機中', '実行中']);
  assert.deepEqual(table.rows.map(r => r[0].children[0].text), ['管理操作', 'アクセスの判定']);
  assert.deepEqual(table.rows.map(r => r[1].text), ['NDJSON', 'NDJSON']);
  let modal;
  const d = harness({uiModal: opts => { modal = opts; return {close() {}}; }, apiFetch: async () => ({ok: true, body: {id: 'j1', status: 'failed', from: '2026-09-14T00:00:00Z', to: '2026-09-15T00:00:00Z', error_code: 'query_failed', metadata: {progress_phase: 'exporting', rows_exported: 4, last_progress_at: '2026-09-14T01:00:00Z'}}})}, 'ja');
  await d.c.laExportDetails({id: 'j1'}, {disabled: false});
  const text = modal.body.map(p => p.text).join('\n');
  assert.match(text, /状態：失敗/); assert.match(text, /進み具合：出力中/); assert.match(text, /失敗の理由：ログを読み込めませんでした/);
  assert.match(text, /開始：formatted 2026-09-14T00:00:00Z/);
  assert.doesNotMatch(text, /query_failed|exporting|：failed/);
});

test('a refused export cancellation says it was not cancelled, not that it could not be confirmed', async () => {
  const h = harness({...analyst, apiFetch: async () => ({ok: false, status: 403, body: {error: 'admin permission admin.export.cancel.all is required'}})}, 'ja');
  h.c.laExports = async () => {};
  await h.c.laCancelExport({id: 'j1'}, {disabled: false}, {});
  assert.equal(h.toasts[0][0], 'エクスポートを中止できませんでした。この操作をする権限がありません。');
});

test('the admin log names how an administrator signed in, as the server writes it', () => {
  const h = harness({}, 'ja');
  assert.equal(h.c.laAuthMethodBadge('admin_api_token').text, 'API トークン');
  assert.equal(h.c.laAuthMethodBadge('break_glass').text, '緊急用のマスターキー');
  assert.equal(h.c.laAuthMethodBadge('admin_session').text, '管理画面');
});

test('a DLP finding\'s severity, action and mode read in Japanese', () => {
  const h = harness({}, 'ja');
  const cell = h.c.laInspectionFindingCell({finding_type: 'dlp_match', severity: 'high', metadata: {dlp_identifier_types: ['my_number', 'credit_card'], dlp_action: 'block'}});
  const badges = Array.from(cell.children.filter(n => n.tag === 'badge'), n => n.label);
  assert.deepEqual(badges, ['高', 'ブロック']);
  assert.ok(cell.children.some(n => n.text === 'マイナンバー、クレジットカード番号'));
  const observed = h.c.laInspectionFindingCell({finding_type: 'dlp_match', severity: 'warning', metadata: {dlp_identifier_types: ['email'], dlp_action: 'observe'}});
  assert.deepEqual(Array.from(observed.children.filter(n => n.tag === 'badge'), n => n.label), ['注意', '観測']);
  assert.equal(h.c.laInspectionModeCell({inspection_mode: 'default_tls_decrypt'}).text, '既定で傍受');
  assert.equal(h.c.laInspectionModeCell({inspection_mode: 'default_tls_decrypt'}).title, 'default_tls_decrypt');
});

test('a DLP record names the number of values, the action, the policy and the destination', async () => {
  const modals = [];
  const h = harness({uiModal: m => (modals.push(m), {close() {}}), apiFetch: async (_, path) => path === '/admin/dlp-policies'
    ? {ok: true, body: {policies: [{id: 'dlpp_1', tenant_id: 'other', name: '別'}, {id: 'dlpp_1', tenant_id: 't', name: 'AI に送る内容の確認'}]}} : {ok: false, status: 500}}, 'ja');
  vm.runInContext(readFileSync(new URL('./dlpfindings.js', import.meta.url), 'utf8'), h.c);
  const row = {finding_type: 'dlp_match', tenant_id: 't', application_id: 'app_swg_egress', masked: true, metadata: {dlp_identifier_types: ['credit_card', 'cust_no'],
    dlp_findings: [{type: 'credit_card', count: 6}, {type: 'cust_no', count: 10, at_least: true}], dlp_count_basis: 'different_values',
    dlp_action: 'block', dlp_rule_id: 'dlpp_1', dlp_destination: 'ai.example.com', request_content_type: 'text/csv'}};
  const found = 'クレジットカード番号：6件、cust_no：10件以上';
  assert.ok(allNodes(h.c.laInspectionFindingCell(row)).some(n => n.text === found));
  h.c.laDetail(row); await new Promise(r => setTimeout(r));
  const texts = allNodes({children: modals[0].body}).filter(n => n.tag === 'span').map(n => n.text);
  for (const want of ['検出したもの', found, '動作', 'ブロック', 'DLP ポリシー', 'AI に送る内容の確認', '宛先', 'ai.example.com', '送信内容の形式', '値の伏せ字', 'はい']) assert.ok(texts.includes(want), want + ' in ' + texts);
  assert.ok(!texts.includes('app_swg_egress') && !texts.includes('dlpp_1'));
  // Counts of occurrences, from before 0.5.4, are not shown as numbers of values.
  assert.equal(h.c.laDlpFound({metadata: {...row.metadata, dlp_count_basis: undefined}}), 'クレジットカード番号、cust_no');
  const unread = reason => h.c.laDlpFound({finding_type: 'dlp_not_inspected', metadata: {dlp_not_inspected_reason: reason}});
  assert.deepEqual([unread('too_large'), unread('not_opened')], ['大きすぎるファイル', '中身を読めないファイル']);
});

test('audit file-write health is asked for and shown only to the operator outside any tenant', async () => {
  const tenant = harness({...tenantAdmin});
  await tenant.c.laAuditWriterHealth(tenant.host);
  assert.equal(tenant.calls.length, 0); assert.equal(tenant.host.children.length, 0);
  const op = harness({...operator, apiFetch: async (...a) => { op.calls.push(a); return {ok: true, body: {status: 'healthy', primary_failures: 0, hook_failures: 0}}; }});
  await op.c.laAuditWriterHealth(op.host);
  assert.equal(op.calls.length, 1); assert.ok(op.host.children.length > 0);
});

test('an admin-log row about the tenant on screen names it as the header does', () => {
  const h = harness({operatingOrganizationName: 'Kaede Foods', operateTenant: '', idpSession: {tenant_id: 'tenant_a'}}, 'ja');
  const own = h.c.laAuditTarget({target_type: 'admin_tenant_model', target_id: 'tenant_a'});
  assert.equal(own.text, 'テナント：Kaede Foods'); assert.equal(own.title, 'tenant_a');
  assert.equal(h.c.laAuditTarget({target_type: 'tenant', target_id: 'tenant_b'}), 'テナント：tenant_b');
});

test('a log search the server refuses or cannot read says so in Japanese without a status code', async () => {
  for (const [response, want] of [[{ok: false, status: 403}, 'この記録を見る権限がありません。'], [{ok: false, status: 500}, 'ログを読み込めませんでした。しばらくしてから、もう一度試してください。'], [{ok: true, body: {}}, '検索の結果を読み込めませんでした。もう一度検索してください。']]) {
    const h = harness({apiFetch: async () => response}, 'ja');
    const host = h.el('div'); host.isConnected = true;
    await h.c.laLoadStream(host, null, null, false);
    const error = h.states.find(s => s[1] === 'error');
    assert.equal(error[2], want);
  }
});

// 0.5.3: the User column shows a person's name; typing that name into the User box found none of their records.
test('the User box asks for the people the typed name belongs to, with their source', async () => {
  const people = new Map([['keycloak\u0000s-1', '見本 花子'], ['okta\u0000s-2', '見本 太郎'], ['okta\u0000s-3', 'Someone']]);
  const h = harness({...tenantAdmin, rulePeopleDirectory: async () => people,
    apiFetch: async (...a) => { h.calls.push(a); return {ok: true, status: 200, body: {rows: [], total_matches: 0}}; }}, 'ja');
  vm.runInContext("_laStream = 'access'; _laFilters = {user_id: ' 見本 '}", h.c);
  await h.c.laLoadStream(h.host, h.el('div'), h.el('div'));
  const asked = new URL('http://x' + h.calls.find(a => a[1].startsWith('/admin/logs/'))[1]).searchParams;
  assert.equal(asked.get('person'), '見本\nkeycloak\ts-1\nokta\ts-2');
  assert.equal(asked.get('user_id'), null);
});

// 0.5.3 review: a person past the first page of the directory, or past the fiftieth of a name, was left out of the
// search without a word.
test('a search by name asks for everybody of that name, or for more of the name', async () => {
  for (const [count, asks] of [[50, true], [51, false]]) {
    const people = new Map(Array.from({length: count}, (_, i) => ['okta\u0000s-' + i, '見本 ' + i]));
    people.complete = true;
    const h = harness({...tenantAdmin, rulePeopleDirectory: async () => people,
      apiFetch: async (...a) => { h.calls.push(a); return {ok: true, status: 200, body: {rows: [], total_matches: 0}}; }}, 'ja');
    vm.runInContext("_laStream = 'access'; _laFilters = {user_id: '見本'}", h.c);
    await h.c.laLoadStream(h.host, h.el('div'), h.el('div'));
    const search = h.calls.find(a => a[1].startsWith('/admin/logs/'));
    assert.equal(!!search, asks);
    if (asks) assert.equal(new URL('http://x' + search[1]).searchParams.get('person').split('\n').length, 51);
    else assert.match(h.states.at(-1)[2], /50人を超えています/);
  }
});

test('a search by name says when the names could not be read', async () => {
  const people = new Map(); people.complete = false;
  const h = harness({...tenantAdmin, rulePeopleDirectory: async () => people,
    apiFetch: async () => ({ok: true, status: 200, body: {rows: [], total_matches: 0}})}, 'ja');
  vm.runInContext("_laStream = 'access'; _laFilters = {user_id: 'kim'}", h.c);
  await h.c.laLoadStream(h.host, h.el('div'), h.el('div'));
  assert.ok(h.nodes.some(n => /ユーザーの名前を読み込めなかった/.test(n.text || '')));
});

test('the People directory is read to its last page, and a missing page is not a whole directory', async () => {
  const pages = {'': {identities: [{id: 'a'}], next_cursor: 'c1'}, c1: {identities: [{id: 'b'}], next_cursor: 'c2'}, c2: {identities: [{id: 'c'}]}};
  const read = async (answer) => harness({apiFetch: async (_m, path, _b, plane) => {
    assert.equal(plane, 'control');
    return answer(new URL('http://x' + path).searchParams.get('cursor') || '');
  }}).c.readPeopleDirectory();
  const all = await read(c => ({ok: true, status: 200, body: {tenant_id: 't', ...pages[c]}}));
  assert.equal(all.ok, true);
  assert.deepEqual(JSON.parse(JSON.stringify(all.body.identities.map(i => i.id))), ['a', 'b', 'c']);
  assert.equal((await read(c => c === 'c2' ? {ok: false, status: 503} : {ok: true, body: {tenant_id: 't', ...pages[c]}})).ok, false);
  assert.equal((await read(() => ({ok: true, body: {tenant_id: 't', ...pages.c1, next_cursor: 'same'}}))).ok, false);
  assert.equal((await read(c => ({ok: true, body: {tenant_id: c ? 'other' : 't', ...pages[c]}}))).ok, false);
});

test('a device risk a DLP policy raised names the policy as the one who acted', () => {
  assert.equal(harness({}, 'ja').c.laAuditActor({actor_user_id: 'system:dlp'}).text, 'DLP ポリシー（自動）');
});

test('the badges on a record are words in the reader\'s language', () => {
  const h = harness({}, 'ja');
  h.c.laDevicePostureCell({disk_encryption_enabled: false, firewall_enabled: true});
  h.c.laIdentityCell({user_id: 'kim', delegated_access_grant_id: 'g', human_approval_event_id: 'h'});
  const shown = h.nodes.map(n => n.text || '').join(' ');
  for (const word of ['未暗号化', 'ファイアウォール 有効', '委任', '承認']) assert.ok(shown.includes(word), word);
  assert.doesNotMatch(shown, /enc|fw|grant|approval/);
});
