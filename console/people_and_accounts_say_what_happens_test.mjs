import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// People & Service Accounts, found writing its help: removing a person was said not to change access (rules that
// name people read the list); read-only roles were offered writes the server refuses; refusals and lists that could
// not be read showed "HTTP 403" or the server's English; states and sources showed raw values (degraded, manual,
// suspended, expired, approved); every new account read High with no reason; an existing ID was replaced silently;
// a delegation's account was never checked; delegations claimed checks only a lab-mode server makes.
const source = readFileSync(new URL('./peopleaccounts.js', import.meta.url), 'utf8');
const person = {id: 'alice', tenant_id: 'tenant', subject: 'alice', email: 'alice@example.test', source: 'manual', status: 'active'};
const account = {id: 'bot', tenant_id: 'tenant', name: 'CI bot', nhi_type: 'service_account', owner_user_id: 'alice', status: 'active'};
const grant = {id: 'grant-1', tenant_id: 'tenant', actor_nhi_id: 'bot', subject_user_id: 'alice', tool_ids: [], scopes: [], status: 'active', expires_at: '2099-01-01T00:00:00Z'};
const readOnly = ['admin.identity.read', 'admin.nhi.read', 'admin.delegated_grants.read', 'admin.approval.read', 'admin.tool_call_events.read', 'admin.tenant.read'];
const adminRole = [...readOnly, 'admin.identity.write', 'admin.risk.read', 'admin.risk.write', 'admin.nhi.write', 'admin.policy.read', 'admin.policy.write', 'admin.delegated_grants.write', 'admin.delegated_grants.revoke'];

function replies(over = {}) {
  return (method, path) => {
    const body = {
      '/admin/human-identities/sources/health': {tenant_id: 'tenant', status: 'ok', source_count: 1, stale_after_seconds: 86400, sources: [{source: 'manual', status: 'ok'}]},
      '/admin/human-identities/sources': {sources: [{source: 'manual', total: 1, active: 1, expired: 0}]},
      '/admin/human-identities/import-runs': {runs: []},
      '/admin/human-identities': {tenant_id: 'tenant', identities: [person, {...person, id: 'bob', subject: 'bob', status: 'suspended'}]},
      '/admin/risk-signals?entity_type=user': {entity_type: 'user', tenant_id: 'tenant', high_risk: {}},
      '/admin/non-human-identities': {tenant_id: 'tenant', count: 1, identities: [account]},
      '/admin/non-human-identities/risk': {tenant_id: 'tenant', total: 1, identities: [{id: 'bot', severity: 'high', signals: ['no_expiry_long_lived', 'scope_overbroad', 'unused']}]},
      '/admin/policies?limit=1000': {tenant_id: 'tenant', count: 0, policies: []},
      '/admin/delegated-grants?limit=1000': {grants: [grant, {...grant, id: 'old', status: 'revoked', revoked_at: '2026-01-01T00:00:00Z', application_id: 'payroll'}], count: 2},
      '/admin/tenant': {tenant_id: 'tenant'},
      '/admin/tool-call-events': {events: [{id: 'e', tenant_id: 'tenant', actor_nhi_id: 'bot', tool_id: 'read', timestamp: '2026-01-01T00:00:00Z', decision: 'deny'}], count: 1},
      '/admin/human-approval-events': {approvals: [{id: 'a', tenant_id: 'tenant', subject_user_id: 'alice', created_at: '2026-01-01T00:00:00Z', approval_result: 'denied'}], count: 1},
      ...over,
    }[path];
    if (body && body.__reply) return body.__reply;
    return body === undefined ? {ok: false, status: 404} : {ok: true, status: 200, body};
  };
}

function fixture({permissions, operate = '', over = {}} = {}) {
  const calls = [], states = [], toasts = [], modals = [], fields = {}, confirms = [];
  function el(tag, attrs = {}, children = []) {
    let text = attrs.text || '';
    const listeners = {};
    const n = {tag, attrs, children: [], disabled: Object.hasOwn(attrs, 'disabled') && attrs.disabled != null, value: attrs.value || '',
      appendChild(c) { if (c != null) this.children.push(typeof c === 'object' ? c : el('text', {text: String(c)})); return c; },
      addEventListener(e, fn) { listeners[e] = fn; }, click() { return (listeners.click || attrs.onClick)?.(); }, input() { return listeners.input?.(); },
      getAttribute(k) { return attrs[k]; }, setAttribute(k, v) { attrs[k] = String(v); },
      querySelectorAll(s) { const tags = s.split(','); return this.children.flatMap(c => [c, ...c.querySelectorAll('*')]).filter(c => s === '*' || tags.includes(c.tag) || (s.startsWith('[') && Object.hasOwn(c.attrs, s.slice(1, -1)))); },
    };
    Object.defineProperty(n, 'textContent', {get() { return text + this.children.map(c => c.textContent).join(''); }, set(v) { text = String(v); this.children = []; }});
    Object.defineProperty(n, 'innerHTML', {set() { n.textContent = ''; }});
    for (const c of [children].flat(Infinity)) n.appendChild(c);
    return n;
  }
  const answer = replies(over);
  const context = vm.createContext({el, bl: b => b.ja, document: {createTextNode: s => el('text', {text: s})}, window: {dsseFormatTime: s => s},
    idpSession: permissions ? {tenant_id: 'tenant', permissions} : null, operateTenant: operate,
    apiFetch: async (method, path, body) => { calls.push({method, path, body}); return method === 'GET' ? answer(method, path) : {ok: true, status: 200, body: {...body, tenant_id: 'tenant'}}; },
    uiState: (host, state, message, retry) => { host.innerHTML = ''; states.push({state, message, retry}); },
    freshRender: host => { const n = (host.seq || 0) + 1; host.seq = n; return () => host.seq === n; },
    uiToast: (message, kind) => toasts.push({message, kind}), uiBadge: (text, kind) => el('span', {text, 'data-kind': kind}), emptyBox: text => el('div', {text}),
    uiField: spec => {
      const input = el(spec.type === 'select' ? 'select' : 'input', {value: spec.value || ''}); let error = '';
      const f = {spec, input, el: el('div', {}, [input]), get: () => String(input.value).trim(), validate: () => !spec.required || String(input.value).trim() !== '', focus() {}, setError: v => { error = v; }, error: () => error};
      fields[spec.name] = f; return f;
    },
    uiModal: spec => { const m = {spec, el: el('div', {}, [spec.body, spec.footer]), closed: false, close() { this.closed = true; spec.onClose?.(); }}; modals.push(m); return m; },
    uiConfirm: async spec => { confirms.push(spec); return true; },
  });
  vm.runInContext(source, context);
  return {context, host: el('div'), calls, states, toasts, modals, fields, confirms};
}
const buttons = n => n.querySelectorAll('button').map(b => b.textContent);
const writes = f => f.calls.filter(c => c.method !== 'GET');
const settle = () => new Promise(resolve => setImmediate(resolve));

test('a role that may only read is not offered the changes the server refuses', async () => {
  for (const [permissions, operate, offered] of [[readOnly, '', false], [adminRole, '', true], [['*'], '', true], [['admin.tenant.admin'], 'tenant_customer', true], [undefined, '', true]]) {
    const f = fixture({permissions, operate});
    await f.context.paPeople(f.host);
    assert.equal(buttons(f.host).includes('手動で追加'), offered, 'people ' + permissions);
    assert.equal(buttons(f.host).includes('外す'), offered);
    assert.equal(f.host.textContent.includes('手動で追加できます'), offered);
    const g = fixture({permissions, operate}); await g.context.paAccounts(g.host);
    assert.equal(buttons(g.host).includes('+ アカウントを追加'), offered);
    const h = fixture({permissions, operate}); await h.context.paDelegations(h.host);
    assert.equal(buttons(h.host).includes('+ 委任を追加'), offered);
    assert.equal(buttons(h.host).includes('失効'), offered);
  }
});

test('a list the role may not read says so in Japanese, without "Error:", "HTTP" or a permission name', async () => {
  const refused = {__reply: {ok: false, status: 403, body: {error: 'admin permission admin.identity.read is required'}}};
  const f = fixture({over: {'/admin/human-identities/sources/health': refused}});
  await f.context.paPeople(f.host);
  assert.equal(f.states.at(-1).message, 'この一覧を見る権限がありません。');
  const g = fixture({over: {'/admin/non-human-identities': {__reply: {ok: false, status: 503}}}});
  await g.context.paAccounts(g.host);
  assert.equal(g.states.at(-1).message, 'アカウントの一覧を読み込めませんでした。もう一度試してください。');
  const h = fixture({over: {'/admin/tool-call-events': {broken: true}}});
  await h.context.paActivity(h.host);
  assert.equal(h.states.at(-1).message, '記録を読み込めませんでした。もう一度試してください。');
  for (const s of [f, g, h]) assert.doesNotMatch(s.states.at(-1).message, /Error|HTTP|admin\./);
});

test('removing a person says what it changes for rules that name people', async () => {
  const f = fixture(); await f.context.paPeople(f.host);
  f.context.paPeople = async () => {};
  await f.host.querySelectorAll('button').find(b => b.textContent === '外す').click();
  const body = f.confirms.at(-1).body;
  assert.match(body, /ユーザーを指定したルールでは、このユーザーの接続を誰のものか分からない接続として扱うため、「許可」のルールでは通らなくなります/);
  assert.doesNotMatch(body, /変わりません/);
  assert.doesNotMatch(source, /does NOT grant access|this does not change access|アクセスは与えません/);
});

test('the directory banner, sources and statuses read in Japanese', async () => {
  const f = fixture({over: {'/admin/human-identities/sources/health': {tenant_id: 'tenant', status: 'degraded', reasons: ['source_import_error', 'source_observation_missing', 'source_policy_unobserved'], source_count: 2, stale_after_seconds: 86400, sources: [{source: 'hr', status: 'degraded'}, {source: 'manual', status: 'unknown'}]}}});
  await f.context.paPeople(f.host);
  const text = f.host.textContent;
  assert.match(text, /取り込み元2件 · 要確認/);
  assert.match(text, /最後の取り込みに失敗した取り込み元があります。一度も取り込んでいない取り込み元があります。/);
  assert.equal(text.match(/一度も取り込んでいない/g).length, 1);
  assert.match(text, /手動で追加/);
  assert.match(text, /停止中/);
  assert.doesNotMatch(text, /degraded|manual|suspended|source_/);
});

test('an account\'s risk says what it is made of, and its status is in Japanese', async () => {
  const f = fixture({over: {'/admin/non-human-identities': {tenant_id: 'tenant', count: 1, identities: [{...account, status: 'suspended'}]}}});
  await f.context.paAccounts(f.host);
  assert.match(f.host.textContent, /高有効期限が90日より先（期限なしを含む）、使えるアプリを絞っていない、30日以上使われていない（未使用を含む）/);
  assert.match(f.host.textContent, /停止中/);
  assert.doesNotMatch(f.host.textContent, /scope_overbroad|suspended/);
});

test('adding under an existing account ID asks before replacing it', async () => {
  const f = fixture(); await f.context.paAccounts(f.host);
  f.context.paAccounts = async () => {};
  f.context.openAccountForm(f.host);
  const m = f.modals.at(-1);
  f.fields.id.input.value = 'bot'; f.fields.name.input.value = 'Other'; f.fields.owner.input.value = 'alice';
  f.context.uiConfirm = async spec => { f.confirms.push(spec); return false; };
  await m.el.querySelectorAll('button').find(b => b.textContent === '追加').click();
  assert.equal(f.confirms.at(-1).title, 'すでにあるアカウントを置き換えますか？');
  assert.equal(writes(f).length, 0);
  f.context.uiConfirm = async spec => { f.confirms.push(spec); return true; };
  await m.el.querySelectorAll('button').find(b => b.textContent === '追加').click();
  assert.equal(writes(f).length, 1);
  const g = fixture(); await g.context.paAccounts(g.host); g.context.paAccounts = async () => {};
  g.context.openAccountForm(g.host); g.fields.id.input.value = 'new-bot'; g.fields.name.input.value = 'New'; g.fields.owner.input.value = 'alice';
  await g.modals.at(-1).el.querySelectorAll('button').find(b => b.textContent === '追加').click();
  assert.equal(g.confirms.length, 0);
  assert.equal(writes(g).length, 1);
});

test('a refused save says why, not that it may already be saved', async () => {
  const f = fixture(); await f.context.paAccounts(f.host); f.context.paAccounts = async () => {};
  f.context.openAccountForm(f.host);
  f.fields.id.input.value = 'new-bot'; f.fields.name.input.value = 'New'; f.fields.owner.input.value = 'alice';
  f.context.apiFetch = async () => ({ok: false, status: 403, body: {error: 'admin permission admin.nhi.write is required'}});
  const m = f.modals.at(-1);
  await m.el.querySelectorAll('button').find(b => b.textContent === '追加').click();
  const shown = m.el.querySelectorAll('*').find(n => n.attrs.role === 'alert');
  assert.equal(shown.textContent, 'この変更をする権限がありません。');
  assert.equal(shown.title, 'admin permission admin.nhi.write is required');
});

test('a delegation names an account the tenant has, and an existing ID is asked about or refused', async () => {
  const f = fixture(); await f.context.paDelegations(f.host);
  f.context.paDelegations = async () => {};
  f.context.openDelegationForm(f.host);
  const m = f.modals.at(-1), add = () => m.el.querySelectorAll('button').find(b => b.textContent === '追加').click();
  assert.deepEqual(f.fields.nhi.el.querySelectorAll('option').map(o => o.attrs.value), ['bot']);
  f.fields.id.input.value = 'grant-2'; f.fields.nhi.input.value = 'b0t'; f.fields.subj.input.value = 'alice';
  await add();
  assert.equal(f.fields.nhi.error(), 'この ID のサービスアカウントはありません。入力欄の候補から選んでください。');
  assert.equal(writes(f).length, 0);
  f.fields.nhi.input.value = 'bot'; f.fields.id.input.value = 'old';
  await add();
  assert.equal(f.fields.id.error(), '失効済みや期限切れの委任は、有効に戻せません。別の ID で追加してください。');
  assert.equal(writes(f).length, 0);
  f.fields.id.input.value = 'grant-1';
  f.context.uiConfirm = async spec => { f.confirms.push(spec); return false; };
  await add();
  assert.equal(f.confirms.at(-1).title, 'すでにある委任を置き換えますか？');
  assert.equal(writes(f).length, 0);
  f.fields.id.input.value = 'grant-2';
  await add();
  assert.equal(writes(f).length, 1);
});

// Delegations exist only in lab mode now (the tab is not offered elsewhere), so the tab no longer qualifies itself.
test('delegations say what they record, and their states read in Japanese', async () => {
  const f = fixture(); await f.context.paDelegations(f.host);
  assert.match(f.host.textContent, /サービスアカウントがユーザーの代わりに操作してよいことを記録します。/);
  assert.doesNotMatch(f.host.textContent, /ラボモード/);
  assert.doesNotMatch(source, /ポリシー、範囲、有効期限の確認が適用されます/);
  assert.match(f.host.textContent, /失効済み/);
  assert.match(f.host.textContent, /アプリ「payroll」/);
  assert.doesNotMatch(f.host.textContent, /revoked|app:/);
  const g = fixture(); await g.context.paActivity(g.host);
  assert.match(g.host.textContent, /拒否/); assert.match(g.host.textContent, /却下/);
  assert.doesNotMatch(g.host.textContent, /deny|denied/);
});

test('an empty directory does not send the reader to connect a source from this screen', async () => {
  const f = fixture({over: {'/admin/human-identities/sources/health': {tenant_id: 'tenant', status: 'ok', source_count: 0, stale_after_seconds: 86400, sources: []}, '/admin/human-identities/sources': {sources: []}, '/admin/human-identities': {tenant_id: 'tenant', identities: []}}});
  await f.context.paPeople(f.host);
  assert.match(f.host.textContent, /ユーザーはまだいません。下の「手動で追加」で追加できます。/);
  assert.doesNotMatch(source, /取り込み元としてつなぐ|Connect an IdP\/HR source/);
  const g = fixture({permissions: readOnly, over: {'/admin/human-identities/sources/health': {tenant_id: 'tenant', status: 'ok', source_count: 0, stale_after_seconds: 86400, sources: []}, '/admin/human-identities/sources': {sources: []}, '/admin/human-identities': {tenant_id: 'tenant', identities: []}}});
  await g.context.paPeople(g.host);
  assert.match(g.host.textContent, /ユーザーはまだいません。/);
  assert.doesNotMatch(g.host.textContent, /手動で追加/);
});

test('a refused risk change says why and offers no pointless retry', async () => {
  const f = fixture(); f.context.paPeople = async () => {};
  f.context.apiFetch = async () => ({ok: false, status: 403, body: {error: 'admin permission admin.risk.write is required'}});
  await f.context.setUserRisk(person, 'high', f.host);
  f.context.paDrawRiskNotices(f.host);
  assert.match(f.host.textContent, /この変更をする権限がありません。/);
  assert.doesNotMatch(f.host.textContent, /反映されている可能性|admin\.risk/);
  assert.equal(buttons(f.host).includes('リスクの変更を再試行'), false);
  await settle();
});
