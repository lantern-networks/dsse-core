import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// Access Approvals, found writing its help: a list the role may not read showed "Error: HTTP 403", a refused
// revocation showed the server's English sentence, and the retry buttons read 「もう一度失効」 where every other
// screen says 再試行.
const source = readFileSync(new URL('./grants.js', import.meta.url), 'utf8');
const grant = {grant_id: 'g1', tenant_id: 'tenant', user_id: 'person', user_display_name: 'Alice', idp_id: 'idp', issued_at: '2026-01-01T00:00:00Z', expires_at: '2099-01-01T00:00:00Z'};

function fixture(lang = 'ja') {
  const states = [], toasts = [];
  function el(tag, attrs = {}, children = []) {
    let text = attrs.text || '';
    const n = {tag, attrs, children: [], disabled: false,
      appendChild(c) { if (c != null) this.children.push(typeof c === 'object' ? c : el('text', {text: String(c)})); return c; },
      setAttribute(k, v) { attrs[k] = v; }, querySelector(s) { return this.querySelectorAll(s)[0] || null; },
      querySelectorAll(s) { return this.children.flatMap(c => [c, ...c.querySelectorAll('*')]).filter(c => s === '*' || c.tag === s); },
    };
    Object.defineProperty(n, 'textContent', {get() { return text + this.children.map(c => c.textContent).join(''); }, set(v) { text = String(v); this.children = []; }});
    Object.defineProperty(n, 'innerHTML', {set() { n.textContent = ''; }});
    for (const c of [children].flat(Infinity)) n.appendChild(c);
    return n;
  }
  const context = vm.createContext({el, bl: b => b[lang], document: {createTextNode: s => el('text', {text: s})}, window: {dsseFormatTime: s => s},
    apiFetch: async () => ({ok: true, status: 200, body: {}}),
    uiState: (host, state, message) => { host.innerHTML = ''; states.push({state, message}); },
    freshRender: host => { const n = (host.seq || 0) + 1; host.seq = n; return () => host.seq === n; },
    uiToast: (message, kind) => toasts.push({message, kind}), uiBadge: text => el('span', {text}),
    paSearchTable: (p, rows, hay, table) => table(rows), uiConfirm: async () => true,
  });
  vm.runInContext(source, context);
  return {context, host: el('div'), states, toasts};
}

test('a list the role may not read, or cannot be read, is said in Japanese without "Error:" or "HTTP"', async () => {
  for (const [reply, want] of [
    [{ok: false, status: 403, body: {error: 'admin permission admin.grants.read is required'}}, 'アクセス承認を見る権限がありません。'],
    [{ok: false, status: 503, body: {error: 'grant store unavailable'}}, 'アクセス承認を読み込めませんでした。もう一度試してください。'],
    [{ok: true, status: 200, body: {grants: 'not a list'}}, 'アクセス承認を読み込めませんでした。もう一度試してください。'],
  ]) {
    const f = fixture();
    f.context.apiFetch = async (m, p) => p === '/admin/grants' ? reply : {ok: true, status: 200, body: {tenant_id: 'tenant'}};
    await f.context.renderGrantsList(f.host);
    assert.equal(f.states.at(-1).state, 'error');
    assert.equal(f.states.at(-1).message, want);
  }
});

test('a refused revocation says why, keeps the server sentence as the tooltip, and offers no pointless retry', async () => {
  for (const [reply, want] of [
    [{ok: false, status: 403, body: {error: 'admin permission admin.grants.write is required'}}, 'アクセス承認を失効させる権限がありません。'],
    [{ok: false, status: 404, body: {error: 'grant not found'}}, 'この承認は見つかりませんでした。一覧を再読み込みしてください。'],
  ]) {
    const f = fixture(); f.context.renderGrantsList = async () => {};
    f.context.apiFetch = async () => reply;
    await f.context.revokeGrant(grant, f.host, 'Alice');
    const notice = [...f.host.__grantNotices.values()][0];
    assert.equal(notice.message, want);
    assert.equal(notice.detail, reply.body.error);
    assert.equal(notice.retry, false);
    f.context.drawGrantNotices(f.host);
    assert.doesNotMatch(f.host.textContent, /admin\.grants|not found|HTTP/);
    assert.equal(f.host.querySelectorAll('button').length, 0);
  }
  // An answer that does not say whether the approval was revoked stays unconfirmed, with its retry.
  const f = fixture(); f.context.renderGrantsList = async () => {};
  f.context.apiFetch = async () => ({ok: false, status: 503, body: {error: 'store failure'}});
  await f.context.revokeGrant(grant, f.host, 'Alice');
  f.context.drawGrantNotices(f.host);
  assert.match(f.host.textContent, /失効させられたかどうか、確かめられませんでした/);
  assert.equal(f.host.querySelectorAll('button')[0].textContent, '失効を再試行');
});

test('the retry buttons say 再試行, as every other screen does', () => {
  const f = fixture();
  f.host.__grantNotices = new Map([['a', {grant, label: 'Alice', partial: true, message: 'x'}], ['b', {grant: {...grant, grant_id: 'g2'}, label: 'Bob', partial: false, message: 'y'}]]);
  f.context.drawGrantNotices(f.host);
  assert.deepEqual(f.host.querySelectorAll('button').map(b => b.textContent), ['失効の保存を再試行', '失効を再試行']);
  assert.doesNotMatch(source, /ja:"もう一度失効"|ja:"失効をもう一度保存"/);
});
