// Parked item A8 (0.5.2). A subject is one person only within its source, and the records named the person
// without it. Logs and AI service usage now name the person with the source the record carries, in parentheses.
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';
// The page-by-page read of the People directory is app.js's own.
const appSource = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
const readPeople = appSource.slice(appSource.indexOf('async function readPeopleDirectory('), appSource.indexOf('// tenantOverride names the organization'));


const read = (f) => readFileSync(new URL('./' + f, import.meta.url), 'utf8');
const el = (tag, props = {}, children = []) => ({tag, props: props || {}, children: Array.isArray(children) ? children : [children]});
const text = (n) => n == null ? '' : typeof n === 'string' ? n : [n.props?.text || '', ...(n.children || []).map(text)].join(' ').replace(/\s+/g, ' ').trim();

function context(lang, extra = {}) {
  const c = vm.createContext({bl: (b) => b[lang], el, uiBadge: (label) => el('span', {text: label}), apiFetch: async () => ({ok: false}), ...extra});
  vm.runInContext(readPeople, c);
  vm.runInContext(read('rules.js'), c);
  return c;
}

test('an access record names the person with their source, the OS account beneath', () => {
  for (const [lang, want] of [['en', 'kim (corp) WIN-1\\kim'], ['ja', 'kim（corp） WIN-1\\kim']]) {
    const c = context(lang);
    vm.runInContext(read('logsaudit.js'), c);
    const row = {user_id: 'WIN-1\\kim', subject_user_id: 'kim', metadata: {person_source: 'corp'}};
    assert.equal(text(c.laIdentityCell(row)), want);
    assert.match(text(c.laFieldRow('subject_user_id', 'kim', row)), lang === 'en' ? /kim \(corp\)/ : /kim（corp）/);
  }
});

test('an access record without the source is shown as before', () => {
  const c = context('en');
  vm.runInContext(read('logsaudit.js'), c);
  assert.equal(text(c.laIdentityCell({user_id: 'kim', subject_user_id: 'kim', metadata: {}})), 'kim');
  assert.equal(text(c.laFieldRow('subject_user_id', 'kim', {subject_user_id: 'kim'})), 'Subject user kim');
});

const ok = (body) => ({ok: true, status: 200, body});
function report(rows) {
  const sum = (k) => rows.reduce((n, r) => n + r[k], 0);
  return {schema_version: 'admin_ai_usage_report.v2', tenant_id: 'own', generated_at: '2026-12-18T00:00:00Z', no_secret_attestation: true,
    window: {requested: '7d', from: '2026-12-17T00:00:00Z', to: '2026-12-18T00:00:00Z'},
    coverage: {source: 'rows', from: '2026-12-17T00:00:00Z', to: '2026-12-18T00:00:00Z', rows: 2, row_cap: 100000, truncated: false},
    total_ai_accesses: sum('accesses'), total_ai_sessions: 1, total_ai_messages: sum('messages'), total_bytes_sent: sum('bytes_sent'), total_bytes_received: sum('bytes_received'),
    services: [{saas_application_id: 'saas_example_ai', name: 'Example AI', sessions: 1, access_count: sum('accesses'), messages: sum('messages'), bytes_sent: sum('bytes_sent'), bytes_received: sum('bytes_received')}],
    by_activity: rows};
}
const activity = (source) => ({identity: 'kim', identity_type: 'user', corporate_user: 'kim', ...(source ? {corporate_user_source: source} : {}), device: 'win-1', app: '', ai_account: '', ai_email: '', ai_name: '', service: 'Example AI', sessions: 1, accesses: 1, messages: 0, bytes_sent: 1, bytes_received: 1});

async function aiUsageTable(rows, identities) {
  const tables = [], versions = new WeakMap();
  const host = {isConnected: true, children: [], appendChild(x) { this.children.push(x); }};
  Object.defineProperty(host, 'innerHTML', {set() { this.children = []; }});
  const c = context('en', {
    operateTenant: '', uiCoverageNote: () => null, uiPeriodSegment: () => el('div'), uiState: () => {},
    simpleTable: (headers, r) => { tables.push({headers, rows: r}); return {headers, rows: r}; },
    freshRender: (n) => { const v = (versions.get(n) || 0) + 1; versions.set(n, v); return () => versions.get(n) === v; },
  });
  c.apiFetch = async (m, path) => path === '/admin/tenant' ? ok({tenant_id: 'own'}) : path === '/admin/human-identities?limit=1000' ? ok({tenant_id: 'own', identities}) : ok(report(rows));
  vm.runInContext(read('aiinsights.js'), c);
  await c.loadAiUsage(host);
  return tables.at(-1).rows.map((r) => text(r[0]));
}

test('AI service usage names each source\'s person apart, by that source\'s name', async () => {
  const who = await aiUsageTable([activity('corp'), activity('partner')], [
    {id: 'kim-corp', tenant_id: 'own', subject: 'kim', source: 'corp', display_name: 'Kim Corporate'},
    {id: 'kim-partner', tenant_id: 'own', subject: 'kim', source: 'partner', display_name: 'Kim Partner'},
  ]);
  assert.deepEqual(who, ['Kim Corporate (corp)', 'Kim Partner (partner)']);
});

test('a source\'s person the directory does not list is not given another source\'s name', async () => {
  const who = await aiUsageTable([activity('partner')], [{id: 'kim-corp', tenant_id: 'own', subject: 'kim', source: 'corp', display_name: 'Kim Corporate'}]);
  assert.deepEqual(who, ['kim (partner)']);
});

test('a record without the source is named as before', async () => {
  const who = await aiUsageTable([activity('')], [{id: 'kim-corp', tenant_id: 'own', subject: 'kim', source: 'corp', display_name: 'Kim Corporate'}]);
  assert.deepEqual(who, ['Kim Corporate']);
});

// 0.5.3: the User column showed the IdP's subject (a UUID) where the DLP findings showed the person's name.
test('an access record names the person as the People directory does, with the recorded subject on hover', () => {
  const c = context('ja');
  vm.runInContext(read('logsaudit.js'), c);
  vm.runInContext(`_laPeople = new Map([['keycloak\\u000092224df2', '見本 花子']])`, c);
  const row = {user_id: 'WIN-1\\kim', subject_user_id: '92224df2', metadata: {person_source: 'keycloak'}};
  const cell = c.laIdentityCell(row);
  assert.equal(text(cell), '見本 花子（keycloak） WIN-1\\kim');
  assert.equal(cell.children[0].props.title, '92224df2');
  assert.match(text(c.laFieldRow('subject_user_id', '92224df2', row)), /見本 花子（keycloak）/);
  assert.equal(text(c.laIdentityCell({...row, metadata: {person_source: 'other'}})), '92224df2（other） WIN-1\\kim', 'another source is another person');
});
