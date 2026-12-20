// A change the server did not make says what was not done, then why. A server error or no answer may have been
// applied, so it says only that the outcome is unknown, never 「〜できませんでした。」 before it; and a refusal the
// screen has no words for is 「〜できませんでした。」 alone, without 「サーバーが受け付けませんでした。」 after it. Also the
// new refusals the server words by code (a subnet, a group rule, a delegation's account), the reads that may now
// answer 503, the TCP connection test, the signed update of the built-in list, and the DLP screens' sign-in and
// permission answers.
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

const read = name => readFileSync(new URL('./' + name, import.meta.url), 'utf8');
const UNKNOWN = '反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。';

function node(tag, props = {}, children = []) {
  const n = {tag, ...props, style: {}, attributes: {}, children: [], handlers: {}, isConnected: true,
    appendChild(c) { if (c != null && c !== false) this.children.push(c); return c; },
    addEventListener(ev, fn) { (this.handlers[ev] ||= []).push(fn); },
    setAttribute(k, v) { this.attributes[k] = v; }, querySelectorAll() { return []; }, querySelector() { return null; },
    get textContent() { return (this.text || '') + this.children.map(c => (c && c.textContent) || '').join(''); },
    set textContent(v) { this.text = String(v); this.children = []; }};
  Object.defineProperty(n, 'innerHTML', {set() { this.children = []; this.text = ''; }, get() { return ''; }});
  for (const c of [children].flat(Infinity)) if (c != null && c !== false) n.appendChild(c);
  return n;
}

function load(lang, files, extra = {}) {
  const toasts = [], states = [];
  const context = vm.createContext({
    bl: x => x[lang], el: node, window: {dsseFormatTime: s => s}, document: {createTextNode: text => ({text, textContent: text}), body: node('body')},
    uiToast: (message, kind) => toasts.push({message, kind}), uiState: (host, kind, message, action) => states.push({kind, message, action}),
    uiBadge: text => node('badge', {text}), freshRender: () => () => true, idpSession: null,
    ...extra,
  });
  for (const f of files) vm.runInContext(read(f), context);
  return {c: context, toasts, states};
}

// ---------------------------------------------------------------------------------------------------------------
// Administrators, operators, tenants, the creation wizard

test('an account change that may have been applied says only that; a refusal keeps its reason', () => {
  const {c} = load('ja', ['administrators.js']);
  for (const status of [500, 502, 503, 504, 0]) assert.equal(c.adminAccountRefusal({ok: false, status, body: {}}), UNKNOWN, status);
  const failed = {en: 'A new link could not be issued. ', ja: 'リンクを再発行できませんでした。'};
  assert.equal(c.adminFailedChange(failed, {ok: false, status: 503, body: {}}), UNKNOWN);
  assert.equal(c.adminFailedChange(failed, {ok: false, status: 400, body: {error: 'something new'}}), 'リンクを再発行できませんでした。');
  assert.equal(c.adminFailedChange(failed, {ok: false, status: 403, body: {}}), 'リンクを再発行できませんでした。この操作をする権限がありません。');
  // A server error whose answer says nothing was done is a refusal.
  assert.equal(c.adminFailedChange({en: '', ja: '招待を作成できませんでした。'}, {ok: false, status: 503, body: {error: 'organization registry is unavailable; invitation was not created'}}),
    '招待を作成できませんでした。サーバーが一時的に応答できませんでした。しばらくしてから、もう一度試してください。');
  const en = load('en', ['administrators.js']).c;
  assert.equal(en.adminFailedChange(failed, {ok: false, status: 400, body: {error: 'something new'}}), 'A new link could not be issued. something new');
});

test('reissuing a link says the outcome is unknown on a server error, and the refusal alone when it has no reason', async () => {
  for (const [answer, said] of [[{ok: false, status: 500, body: {}}, UNKNOWN], [{ok: false, status: 400, body: {error: 'x'}}, 'リンクを再発行できませんでした。']]) {
    const {c, toasts} = load('ja', ['administrators.js'], {apiFetch: async () => answer});
    c.administratorActionContext = () => () => true;
    await c.adminReissue({email: 'a@example.invalid', roles: ['tenant_admin']}, node('div'));
    assert.equal(toasts.at(-1).message, said);
  }
  const {c, toasts} = load('ja', ['administrators.js', 'operators.js'], {apiFetch: async () => ({ok: false, status: 502, body: {}})});
  c.withOperatorTenant = fn => fn('op');
  await c.reissueOperatorLink(node('div'), {email: 'o@example.invalid'});
  assert.equal(toasts.at(-1).message, UNKNOWN);
  c.withOperatorTenant = async () => ({noOperatorTenant: true});
  await c.reissueOperatorLink(node('div'), {email: 'o@example.invalid'});
  assert.match(toasts.at(-1).message, /^リンクを再発行できませんでした。この配備には、オペレーター用のテナントがありません。/);
});

test('a tenant deletion or creation that may have been applied is not said to have failed', async () => {
  const {c} = load('ja', ['administrators.js', 'organizations.js']);
  const failed = {en: 'Not deleted. ', ja: '削除できませんでした。'};
  assert.equal(c.orgFailedChange(failed, {ok: false, status: 400, body: {error: 'something new'}}), '削除できませんでした。');
  assert.equal(c.orgFailedChange(failed, {ok: false, status: 503, body: {error: 'the change could not be confirmed in storage'}}), UNKNOWN);
  assert.equal(c.orgFailedChange({en: '', ja: 'テナントを作成できませんでした。'}, {ok: false, status: 500, body: {}}), UNKNOWN);
  assert.equal(c.orgRefusal({ok: false, status: 500, body: {}}), UNKNOWN);
  assert.equal(c.orgFailedChange(failed, {ok: false, status: 400, body: {error: 'display_name is invalid'}}), '削除できませんでした。表示名に使えない文字が含まれています。');
});

test('the wizard\'s invitation says an unknown outcome as one, and a refusal with no reason without a second refusal', async () => {
  for (const [answer, check] of [
    [{ok: false, status: 500, body: {}}, r => assert.equal(r, '反映されたかどうか確かめられませんでした。「管理者」を開いて、いまの状態を確かめてから、もう一度試してください。')],
    [{ok: false, status: 404, body: {error: 'something new'}}, r => assert.equal(r, '招待を作成できませんでした。あとで「管理者」から招待することもできます。')],
  ]) {
    const {c} = load('ja', ['administrators.js', 'organizationwizard.js'], {apiFetch: async () => answer});
    const r = await c.inviteFirstAdministrator('t1', 'a@example.invalid');
    assert.equal(r.ok, false);
    check(r.reason);
  }
});

test('no screen puts 「〜できませんでした。」 in front of an unknown outcome or of a bare 「サーバーが受け付けませんでした。」', () => {
  for (const f of ['devices.js', 'administrators.js', 'operators.js', 'organizations.js', 'organizationwizard.js', 'agentreleases.js', 'dlplibrary.js']) {
    const s = read(f);
    assert.doesNotMatch(s, /できませんでした。"\s*\}\)\s*\+\s*(deviceWriteFailure|adminAccountRefusal|operatorRefusal|orgRefusal)\(/, f);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// API tokens, Tenant settings, the setup checklist's delegation switch, Licensing: a server error or no answer was
// said to be the server's refusal (「サーバーが受け付けませんでした。」), and on some a raw "TypeError: Failed to fetch"
// or nothing at all.

const FOUR_SCREENS = ['administrators.js', 'apitokens.js', 'tenantsettings.js', 'organizationsetup.js', 'licensing.js'];
const UNKNOWN_EN = 'Whether this took effect could not be confirmed. Reload and check the current state before trying again.';

test('a token, tenant-settings, delegation or seat change answered with a server error or nothing says only that the outcome is unknown', () => {
  const ja = load('ja', FOUR_SCREENS).c, en = load('en', FOUR_SCREENS).c;
  for (const status of [500, 502, 503, 504, 408, 0]) {
    for (const name of ['tokRefusal', 'tenantSettingsRefusal', 'setupDelegationRefusal', 'licensingRefusal']) {
      assert.equal(ja[name]({ok: false, status, body: {}}), UNKNOWN, name + ' ' + status);
      assert.equal(en[name]({ok: false, status, body: {}}), UNKNOWN_EN, name + ' ' + status);
    }
    assert.equal(ja.licensingRefusal({ok: false, status, body: {}}, true), UNKNOWN, 'applying a licence ' + status);
    // Checking a licence changes nothing: it did not run.
    assert.equal(ja.licensingRefusal({ok: false, status, body: {}}, true, true), 'ライセンスを確かめられませんでした。もう一度試してください。', 'checking a licence ' + status);
  }
});

test('on those four screens a refusal keeps its reason, and a server error that says nothing was done stays a refusal', () => {
  const {c} = load('ja', FOUR_SCREENS);
  assert.equal(c.tokRefusal({ok: false, status: 403, body: {error: 'a token cannot be given a role you do not hold yourself: super_admin'}}), '自分が持っていないロールは、トークンに付けられません。');
  assert.equal(c.tokRefusal({ok: false, status: 403, body: {error: 'admin permission admin.api_tokens.write is required'}}), 'この操作をする権限がありません。');
  assert.equal(c.tokRefusal({ok: false, status: 400, body: {error: 'something new'}}), 'サーバーが受け付けませんでした。');
  assert.equal(load('en', FOUR_SCREENS).c.tokRefusal({ok: false, status: 400, body: {error: 'something new'}}), 'something new');
  assert.equal(c.tenantSettingsRefusal({ok: false, status: 400, body: {error: 'timezone Mars/Base is not a known IANA zone'}}), 'このタイムゾーンは使えません。');
  assert.equal(c.tenantSettingsRefusal({ok: false, status: 503, body: {error: 'tenant settings could not be read; no changes were saved'}}),
    'テナント設定を読み込めなかったため、保存できませんでした。もう一度試してください。');
  assert.equal(c.setupDelegationRefusal({ok: false, status: 403, body: {error: 'only the own administrators of "t1" can let the operator run it'}}), '運用を任せられるのは、テナントの管理者だけです。');
  assert.equal(c.setupDelegationRefusal({ok: false, status: 403, body: {}}), 'この操作をする権限がありません。');
  assert.equal(c.licensingRefusal({ok: false, status: 404, body: {error: 'no allocation for that tenant'}}), 'このテナントには、割り当てがありません。');
  assert.equal(c.licensingRefusal({ok: false, status: 503, body: {error: 'licensing is not configured on this Edge'}}), 'このサーバーでは、ライセンスを扱っていません。');
  assert.match(c.licensingRefusal({ok: false, status: 400, body: {error: 'licence is not signed by any accepted vendor key'}}, true, true), /署名を検証できませんでした/);
});

test('a token, delegation, seat or licence change that got no answer says the outcome is unknown, not a raw error and not nothing', async () => {
  const noAnswer = async () => { throw new TypeError('Failed to fetch'); };
  const field = spec => ({spec, value: spec.name === 'seats' ? '3' : 'ci', el: node('field'), get() { return this.value; }, validate() { return true; }, setError(m) { this.error = m; }, focus() {}});
  const modals = [];
  const extra = apiFetch => ({apiFetch, uiField: field, uiModal: o => { const m = {...o, close() {}}; modals.push(m); return m; }, uiConfirm: async () => true});
  const click = async b => { for (const fn of b.handlers.click || []) await fn(); };

  // Creating a token.
  let t = load('ja', FOUR_SCREENS, extra(async (m, path) => path === '/admin/rbac/catalog'
    ? {ok: true, status: 200, body: {api_token_default_role: 'auditor', api_token_roles: [{role: 'auditor', permissions: []}]}} : noAnswer()));
  await t.c.openTokenForm(node('div'));
  await click(modals.at(-1).footer[1]);
  assert.equal(t.toasts.at(-1).message, UNKNOWN);

  // The setup checklist's delegation switch: handing it back (turning it on is the tenant's, 0.5.2 C4).
  for (const state of ['done']) {
    t = load('ja', FOUR_SCREENS, extra(noAnswer));
    const control = t.c.organizationDelegationControl({key: 'delegation', state}, 't1', () => {});
    await click(control.children[0]);
    assert.equal(t.toasts.at(-1).message, UNKNOWN, state);
  }

  // Giving seats, and taking them back.
  const tenant = {tenant_id: 't1', display_name: 'One', allocated: 5, used: 2};
  t = load('ja', FOUR_SCREENS, extra(noAnswer));
  await t.c.openAllocate(tenant, {unallocated: 5}, node('div'), node('div'));
  const allocate = modals.at(-1).footer[1];
  await click(allocate);
  assert.equal(t.toasts.at(-1).message, UNKNOWN);
  assert.equal(allocate.disabled, false, 'Save can be pressed again');
  t = load('ja', FOUR_SCREENS, extra(noAnswer));
  await t.c.removeAllocation(tenant, node('div'), node('div'));
  assert.equal(t.toasts.at(-1).message, UNKNOWN);

  // Applying a licence after its check.
  t = load('ja', FOUR_SCREENS, extra(async (m, path) => path === '/admin/license?dry_run=true'
    ? {ok: true, status: 200, body: {change: {seats_now: 0, seats_after: 10, expires_at: '2027-12-31T00:00:00Z'}}} : noAnswer()));
  await t.c.openApplyLicence(node('div'));
  const apply = modals.at(-1);
  apply.body[1].value = '{"licence":"x"}';
  await click(apply.footer[1]);
  assert.equal(apply.footer[1].text, '適用', 'checked');
  await click(apply.footer[1]);
  assert.equal(t.toasts.at(-1).message, UNKNOWN);
  for (const {message} of t.toasts) assert.doesNotMatch(message, /TypeError|Failed to fetch|適用できませんでした|サーバーが受け付けませんでした/);
});

// ---------------------------------------------------------------------------------------------------------------
// Operator access: one act, one word

test('the delegation\'s description uses the button\'s own verb', async () => {
  for (const lang of ['ja']) {
    const host = node('div');
    const {c} = load(lang, ['operatoraccess.js'], {apiFetch: async () => ({ok: true, body: {managed: false, operator_may_enable: true, elevations: []}})});
    await c.loadOperatorAccess(host, node('div'));
    const text = host.textContent;
    assert.match(text, /ただし、オペレーターの側からも「任せている」にできます。その場合は、誰が切り替えたかがここに表示され/);
    assert.doesNotMatch(text, /オンにでき|オンにした/);
    assert.ok(text.includes('任せる'));
  }
  // A change answered with a server error is not said to have been refused.
  const {c} = load('ja', ['administrators.js', 'operatoraccess.js']);
  assert.equal(c.operatorAccessRefusal({ok: false, status: 500, body: {}}), UNKNOWN);
});

// ---------------------------------------------------------------------------------------------------------------
// Refusals the server now words by code

test('a subnet the server cannot read is refused by value, in the words of the form\'s own check', () => {
  const {c} = load('ja', ['networkzones.js']);
  assert.equal(c.nzRefusal({ok: false, status: 400, body: {error: '"10.0.0/8" is not a subnet: give each subnet as a network range such as 10.20.0.0/16', code: 'invalid_subnet', field: 'cidrs', value: '10.0.0/8'}}),
    'サブネットとして読めないものがあります：10.0.0/8。10.20.0.0/16 のような形で入力してください。');
});

test('a group rule that could include nothing is refused by what is wrong with it', () => {
  const {c} = load('ja', ['assets.js']);
  assert.equal(c.assetsRefusal({ok: false, status: 400, body: {error: 'x', code: 'invalid_address_range', field: 'dynamic.subnet', value: '10.0.0.0/33'}}),
    '「10.0.0.0/33」はアドレス範囲として読めません。10.0.0.0/24 のような形で入力してください。');
  assert.equal(c.assetsRefusal({ok: false, status: 400, body: {error: 'x', code: 'platform_with_address_range', field: 'dynamic'}}),
    'OS とアドレス範囲は、どちらか一方だけを指定してください。両方を指定すると、何も一致しなくなります。');
  assert.equal(c.assetGroupRuleRefusal({ok: false, status: 400, body: {error: 'name is required'}}), null);
});

test('a delegation naming an account the tenant does not have, or saved while the accounts cannot be read, says so', () => {
  const {c} = load('ja', ['peopleaccounts.js']);
  const missing = c.paMutationFail({ok: false, status: 400, body: {error: 'actor_nhi_id "nhi-9" is not a service account of this organization', code: 'service_account_not_found', field: 'actor_nhi_id', value: 'nhi-9'}});
  assert.equal(missing.message, 'ID「nhi-9」のサービスアカウントはありません。入力欄の候補から選んでください。');
  const unread = c.paMutationFail({ok: false, status: 503, body: {error: 'the service accounts could not be read', code: 'service_accounts_unavailable'}});
  assert.equal(unread.message, 'サービスアカウントの一覧を読み込めなかったため、保存していません。しばらくしてから、もう一度試してください。');
  assert.doesNotMatch(read('peopleaccounts.js'), /The server does not check the account a delegation names/);
});

// ---------------------------------------------------------------------------------------------------------------
// Sites to Bypass: reads that may answer 503, and a registration whose rule is gone

test('a candidate list the server cannot answer now says so, not that the lists were read wrongly', async () => {
  for (const [status, said] of [[503, 'サーバーが一時的に応答できませんでした。しばらくしてから、もう一度試してください。'], [403, 'この一覧を見る権限がありません。'], [401, 'サインインの有効期限が切れています。もう一度サインインしてください。']]) {
    const {c, states} = load('ja', ['pinned.js'], {operateTenant: '',
      apiFetch: async (m, path) => path === '/admin/tenant' ? {ok: true, status: 200, body: {tenant_id: 't1'}}
        : path.startsWith('/admin/policy-candidates') ? {ok: false, status, body: {error: 'bypass rules cannot be read, so whether a registered site still has its rule is unknown'}}
        : {ok: true, status: 200, body: {tenant_id: 't1', hosts: []}}});
    const content = node('div'), candidates = node('div'), bypass = node('div');
    candidates.querySelectorAll = () => [];
    const view = c.pinnedView(content, candidates, bypass, node('input'), node('button'), () => '');
    await view.load();
    assert.equal(states.at(-1).kind, 'error');
    assert.equal(states.at(-1).message, said, status);
  }
});

test('a registered site whose rule is gone reads as approved and is offered to register again', () => {
  const {c} = load('ja', ['pinned.js'], {idpSession: {permissions: ['admin.policy_candidates.review']}, escapeHtml: s => String(s), uiWhen: s => s});
  const container = {querySelectorAll: () => [], set innerHTML(v) { this.html = v; }, get innerHTML() { return this.html; }};
  c.paintPinned(container, '');
  container._pinnedAll = [{candidate_id: 'c1', tenant_id: 't1', source: 'cert_pinning_detection', candidate_type: 'bypass_policy', status: 'approved',
    host: 'pinned.example.com', registration_host: 'pinned.example.com', confidence: 'medium', failure_count: 4}];
  c.paintPinned(container, '');
  assert.match(container.html, /承認済み/);
  assert.match(container.html, /data-act="materialize"[^>]*data-host="pinned\.example\.com"/);
  assert.doesNotMatch(container.html, /登録しました。反映されたかどうか/);
});

// ---------------------------------------------------------------------------------------------------------------
// The signed update of the built-in list

test('a signed update the server refuses says why, in both languages', () => {
  const cases = [
    ['parse feed envelope: invalid catalog feed snapshot', '適用できませんでした。署名付きの更新として正しい形式ではありません。', 'Not applied: this is not a signed catalog update.'],
    ['feed validation failed (current catalog kept): signed config predefined_catalog_feed expired at 2026-01-01T00:00:00Z', '適用できませんでした。この更新は有効期限が切れています。', 'Not applied: this update has expired.'],
    ['feed validation failed (current catalog kept): signed config signature verification failed', '適用できませんでした。署名か内容が正しくありません。', 'Not applied: its signature or its contents are not valid.'],
    ['feed validation failed (current catalog kept): signed config signing_key_id k2 is not trusted', '適用できませんでした。署名か内容が正しくありません。', null],
    ['feed catalog version 3 is not newer than the applied version 5 (use rollback to go back)', '適用できませんでした。この更新（v3）は、使用中のバージョン（v5）と同じか、それより前のものです。前のバージョンに戻すには、そのバージョンの行で「戻す」を選んでください。',
      'Not applied: this update (v3) is not newer than the version in use (v5). To go back to an earlier version, use Roll back.'],
    ['catalog version 2 is not in the feed history', 'v2 は履歴に見つかりませんでした。一覧を再読み込みしてください。', 'v2 is not in the history. Reload the list.'],
  ];
  for (const [error, ja, en] of cases) {
    assert.equal(load('ja', ['predefined_catalog.js']).c.catalogRefusal({ok: false, status: 400, body: {error}}), ja, error);
    if (en) assert.equal(load('en', ['predefined_catalog.js']).c.catalogRefusal({ok: false, status: 400, body: {error}}), en, error);
  }
  // Anything else keeps the screen's general words.
  assert.equal(load('ja', ['predefined_catalog.js']).c.catalogRefusal({ok: false, status: 400, body: {error: 'decode catalog override request: x'}}), 'サーバーが受け付けませんでした。');
});

// ---------------------------------------------------------------------------------------------------------------
// DLP

test('a DLP change answered 401 says the sign-in expired; a refusal with no reason is the refusal alone', () => {
  const {c} = load('ja', ['dlplibrary.js']);
  assert.equal(c.dlpRefusal({status: 401, body: {error: 'authentication required'}}, 'save').message, '保存できませんでした。サインインの有効期限が切れています。もう一度サインインしてください。');
  assert.equal(c.dlpRefusal({status: 401}, 'delete').message, '削除できませんでした。サインインの有効期限が切れています。もう一度サインインしてください。');
  assert.equal(c.dlpRefusal({status: 418, body: {error: 'x'}}, 'save').message, '保存できませんでした。');
  assert.equal(c.dlpRefusal({status: 400, body: {error: 'x'}}, 'delete').message, '削除できませんでした。');
});

test('a 401 without a body is still a refusal, not an unknown outcome', async () => {
  const {c} = load('ja', ['dlplibrary.js'], {operateTenant: '',
    apiFetch: async (m, path) => m === 'GET' ? (path === '/admin/tenant' ? {ok: true, status: 200, body: {tenant_id: 't1'}} : {ok: true, status: 200, body: {tenant_id: 't1', values: []}})
      : {ok: false, status: 401, body: null}});
  const content = node('div'), section = node('div');
  section.querySelectorAll = () => [];
  const view = c.dlpLibraryView(content, section, 'values', '/admin/dlp-allowlist', () => {});
  await view.load();
  await assert.rejects(view.write('POST', '/admin/dlp-allowlist', {values: []}, view.stamp(), () => true, {verb: 'save'}),
    e => e.message === '保存できませんでした。サインインの有効期限が切れています。もう一度サインインしてください。');
});

test('a delete pressed in the list is not told to close an editor', async () => {
  const {c} = load('ja', ['dlplibrary.js']);
  assert.equal(c.dlpLibraryListChanged('delete'), '一覧かテナントが変わりました。一覧を再読み込みしてから、もう一度試してください。');
  assert.match(c.dlpLibraryListChanged('save'), /編集画面を閉じ/);
  const view = c.dlpLibraryView(node('div'), Object.assign(node('div'), {querySelectorAll: () => []}), 'values', '/x', () => {});
  await assert.rejects(view.write('DELETE', '/admin/dlp-fingerprints?name=a', undefined, 99, () => true), e => !/編集画面/.test(e.message));
});

test('DLP findings a role may not see say so, without a retry', async () => {
  const {c, states} = load('ja', ['dlpfindings.js'], {operateTenant: '',
    apiFetch: async (m, path) => path === '/admin/tenant' ? {ok: true, status: 200, body: {tenant_id: 't1'}} : {ok: false, status: 403, body: {error: 'admin permission admin.dlp.read is required'}}});
  await c.renderDLPFindingsView(node('div'));
  assert.equal(states.at(-1).message, 'DLP の検出結果を見る権限がありません。');
  assert.equal(states.at(-1).action, undefined);
});

// ---------------------------------------------------------------------------------------------------------------
// One state, one word: an invitation nobody has used yet

test('an administrator or operator who has never signed in reads Invited, whichever spelling the server uses', async () => {
  for (const [lang, word] of [['ja', '招待中'], ['en', 'Invited']]) {
    const {c} = load(lang, ['administrators.js']);
    for (const s of ['pending', 'pending_activation']) assert.equal(c.adminStatusLabel(s), word, s);
    const badges = [];
    const o = load(lang, ['operators.js'], {
      uiBadge: (text, kind) => { badges.push({text, kind}); return node('badge', {text}); },
      apiFetch: async (m, path) => path === '/admin/tenants'
        ? {ok: true, body: {tenants: [{tenant_id: 'op', is_operator: true}]}}
        : {ok: true, body: {admins: [{principal_id: 'a1', email: 'a@example.invalid', status: 'pending'}, {principal_id: 'a2', email: 'b@example.invalid', status: 'pending_activation'}, {principal_id: 'a3', email: 'c@example.invalid', status: 'suspended'}]}}});
    await o.c.renderOperatorList(node('div'), node('div'));
    assert.deepEqual(badges.map(b => b.text), [word, word, lang === 'ja' ? '停止中' : 'Suspended']);
  }
});
