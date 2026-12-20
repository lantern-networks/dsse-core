// Sites to Bypass and Built-in Bypass List, found writing the help (0.5.2). Sites to Bypass printed the candidate's
// stored state ("materialized") in both languages, offered every action to read-only roles, and said refusals as
// "Failed: HTTP 403 — <English>". The built-in list offered "Force-inspect", which does what Disable does and forces
// nothing; offered the signed feed's apply and rollback where the server always refuses them; said a refusal as a
// result that could not be confirmed; and showed every entry as bypassed while the whole list was turned off.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const pinned = readFileSync(new URL('./pinned.js', import.meta.url), 'utf8');
const catalog = readFileSync(new URL('./predefined_catalog.js', import.meta.url), 'utf8');
const escapeHtml = (x) => String(x).replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;');

function pinnedContext(lang, permissions) {
  const c = vm.createContext({ URL, bl: (x) => x[lang] || x.en, escapeHtml, idpSession: permissions ? { permissions } : null });
  vm.runInContext(pinned, c);
  return c;
}

test('a candidate\'s state is a word, with the stored value on hover', () => {
  const c = pinnedContext('ja');
  assert.match(c.pinnedStatusPill('materialized'), /title="materialized"[^>]*>登録済み</);
  for (const [s, w] of [['pending', '未対応'], ['approved', '承認済み'], ['rejected', '却下済み'], ['suppressed', '抑制中'], ['dismissed', '見送り済み']]) {
    assert.match(c.pinnedStatusPill(s), new RegExp('>' + w + '<'));
  }
});

test('the review actions are offered only to a reader who may review', () => {
  const rows = [{ candidate_id: 'a', host: 'pin.example', registration_host: 'pin.example', status: 'pending', confidence: 'medium' },
    { candidate_id: 'b', host: 'two.example', registration_host: 'two.example', status: 'approved', confidence: 'high' }];
  for (const [permissions, offered] of [[['admin.policy_candidates.read'], false], [['admin.policy_candidates.review'], true]]) {
    const c = pinnedContext('en', permissions);
    const container = { _pinnedAll: rows, innerHTML: '', querySelectorAll: () => [] };
    c.paintPinned(container, '');
    assert.equal(/data-act=/.test(container.innerHTML), offered, String(permissions));
  }
  // The add-a-site form is likewise only for a reviewer.
  assert.match(pinned, /if \(pinnedCanReview\(\)\) content\.appendChild\(addBar\);/);
});

test('a refusal is said in the reader\'s words, not "HTTP 403 — <English>"', () => {
  const ja = pinnedContext('ja');
  assert.equal(ja.pinnedRequestError({ status: 403, body: { error: 'admin permission admin.policy_candidates.review is required' } }), 'この操作をする権限がありません。');
  assert.match(ja.pinnedRequestError({ status: 500, body: { partial: true, error: 'Removal could not be confirmed' } }), /^操作は途中までしか完了していません。/);
  const en = pinnedContext('en');
  assert.equal(en.pinnedRequestError({ status: 400, body: { error: 'Invalid request' } }), 'Failed: Invalid request');
  assert.doesNotMatch(pinned, /"HTTP " \+ (r|response)\.status/);
  assert.doesNotMatch(pinned, /\{ en: "Error: ", ja: "エラー：" \}/);
  // An unexpected failure is one sentence, not two "could not be confirmed" side by side.
  assert.equal(ja.pinnedThrown(new Error('reset')), '反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。');
  assert.equal(ja.pinnedThrown(ja.pinnedSaid('x')), 'x');
});

function catalogContext({ lang = 'en', permissions = ['admin.policy.read', 'admin.policy.write'], deployment = false } = {}) {
  const c = vm.createContext({ bl: (x) => x[lang] || x.en, escapeHtml, uiWhen: (x) => x, idpSession: permissions ? { permissions } : null,
    answeringForTheDeployment: () => deployment });
  vm.runInContext(catalog, c);
  return c;
}
const host = () => ({ innerHTML: '', textContent: '', querySelector: () => null, querySelectorAll: () => [] });
const entry = { id: 'apple_push', patterns: ['*.push.apple.com'] };

test('Force-inspect is not offered: Disable is, and asks first', () => {
  const c = catalogContext();
  const container = host();
  c.paintCatalog(container, null, { version: 7, entries: [entry, { id: 'windows_update', patterns: ['*.windowsupdate.com'] }], overrides: [{ entry_id: 'windows_update', mode: 'force_inspect' }] });
  assert.doesNotMatch(container.innerHTML, /data-act="force_inspect"|Force-inspect/);
  assert.match(container.innerHTML, /data-act="disabled"/);
  assert.match(container.innerHTML, /data-act="clear"/, 'a saved force_inspect can be restored');
  assert.equal((container.innerHTML.match(/>disabled</g) || []).length, 1, 'a saved force_inspect is shown as disabled');
  assert.doesNotMatch(catalog, /強制傍受/);
});

test('a read-only role gets no override buttons', () => {
  const c = catalogContext({ permissions: ['admin.policy.read'] });
  const container = host();
  c.paintCatalog(container, null, { version: 7, entries: [entry], overrides: [] });
  assert.doesNotMatch(container.innerHTML, /data-act=/);
});

test('the signed feed is applied and rolled back only where the server accepts it', () => {
  const applied = { catalog_version: 2, signing_key_id: 'k', applied_at: '2026-09-17T00:00:00Z' };
  const status = { source: 'feed', catalog_version: 3, stale: false, current: { ...applied, catalog_version: 3 }, history: [applied, { ...applied, catalog_version: 3 }] };
  const tenant = host();
  catalogContext().paintCatalogFeed(tenant, status);
  assert.doesNotMatch(tenant.innerHTML, /feed-apply|feed-envelope|data-rollback/);
  assert.match(tenant.innerHTML, /v2/, 'the history is still shown');
  const operator = host();
  catalogContext({ deployment: true }).paintCatalogFeed(operator, status);
  assert.match(operator.innerHTML, /feed-apply/);
  assert.match(operator.innerHTML, /data-rollback="2"/);
});

test('with the whole list turned off, no entry is shown as bypassed', () => {
  const c = catalogContext({ lang: 'ja' });
  const container = host();
  c.paintCatalog(container, null, { version: 7, entries: [entry], overrides: [] }, true);
  assert.match(container.innerHTML, /一覧全体がオフ/);
  assert.doesNotMatch(container.innerHTML, /傍受しない（既定）/);
  assert.match(container.innerHTML, /「インターネットアクセス」の「OS と証明書確認の通信」の行で切り替えます/);
});

test('a refused change is said as refused, and the screen stays usable', async () => {
  const ok = (body) => ({ ok: true, status: 200, body });
  const doc = { source: 'builtin', version: 7, entries: [entry], overrides: [] };
  const node = () => ({ isConnected: true, innerHTML: '', textContent: '', setAttribute() {}, querySelectorAll: () => [], querySelector: () => null });
  const content = node(), container = node(), feed = node(), ver = node(), button = node(), message = node();
  const c = vm.createContext({ bl: (x) => x.ja || x.en, escapeHtml, uiWhen: (x) => x, operateTenant: '', idpSession: { permissions: ['*'] }, answeringForTheDeployment: () => false,
    freshRender: () => () => true,
    apiFetch: async (method, path) => {
      if (method === 'POST') return { ok: false, status: 403, body: { error: 'the predefined catalog is one document for this deployment, not per organization' } };
      if (path === '/admin/tenant') return ok({ tenant_id: 'own' });
      if (path.startsWith('/admin/inspection-posture')) return ok({ known_bypass_enabled: true });
      if (path.includes('/feed')) return ok({ tenant_id: 'own', scope: 'deployment', data: { source: 'builtin', catalog_version: 7, stale: false, current: null, history: null } });
      return ok({ tenant_id: 'own', scope: 'tenant', data: doc });
    } });
  vm.runInContext(catalog, c);
  c.paintCatalog = () => {}; c.paintCatalogFeed = () => {};
  const view = c.catalogView(content, container, ver, feed, button, message);
  await view.load();
  // Inside a tenant there is no paste box, and the screen still loads.
  assert.equal(message.textContent, '');
  assert.equal(await view.write('/admin/predefined-catalog/feed', {}, 'deployment', () => true), false);
  assert.equal(message.textContent, 'この一覧の更新は配備全体に反映されるため、テナントに入っていないオペレーターだけが行えます。');
  assert.doesNotMatch(message.textContent, /確かめられませんでした/);
});
