// DNS Filtering, SaaS Tenant Restriction and AI service usage, found writing the help (0.5.2). DNS sent a redirect to
// a non-IPv4 address, or a name both blocked and redirected, and showed the server's English refusal with its field
// names; the read-only ECH line read as an instruction. SaaS showed Configure to read-only roles, did not say that
// Microsoft 365 also needs the directory ID, and showed the server's English refusals. AI usage wrote its date range
// in the browser's locale and zone, and marked shadow AI only where the identity itself was a personal account.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const dns = readFileSync(new URL('./dns.js', import.meta.url), 'utf8');
const saas = readFileSync(new URL('./tenant_restriction.js', import.meta.url), 'utf8');
const ai = readFileSync(new URL('./aiinsights.js', import.meta.url), 'utf8');

function el(tag, props = {}, children = []) {
  const n = { tag, ...props, style: {}, value: props.value || '', children: [], handlers: {},
    appendChild(c) { if (c) { c.parent = this; this.children.push(c); } return c; }, addEventListener(ev, fn) { this.handlers[ev] = fn; } };
  Object.defineProperty(n, 'innerHTML', { set() { this.children = []; }, get() { return ''; } });
  for (const c of [children].flat(Infinity)) n.appendChild(c);
  return n;
}
const all = (n) => (n && typeof n === 'object' ? [n, ...(n.children || []).flatMap(all)] : []);

async function dnsEditor({ lang = 'en', deployment = true, policy }) {
  const writes = [], notices = [];
  const root = el('div');
  const c = vm.createContext({ el, bl: (x) => x[lang] || x.en, freshRender: () => () => true, uiState() {}, answeringForTheDeployment: () => deployment,
    uiBadge: (text) => el('span', { text }), uiField: ({ value }) => ({ el: el('input'), get: () => value }),
    uiToast: (message, kind) => notices.push({ message, kind }), uiConfirm: async () => true,
    apiFetch: async (method, path, body) => {
      if (method === 'PUT') { writes.push(body); return { ok: true }; }
      return { ok: true, body: path === '/admin/dns-policy' ? structuredClone(policy) : { connectors: [] } };
    } });
  vm.runInContext(dns, c);
  c.renderDnsView = () => {};
  await c.loadDns(root, root);
  const click = (text) => { const n = all(root).find((x) => x.tag === 'button' && x.text === text); return (n.onClick || n.handlers.click)(); };
  return { c, root, writes, notices, click };
}

test('a redirect to something other than an IPv4 address is caught before it is sent', async () => {
  const f = await dnsEditor({ lang: 'ja', policy: { deny: [], sinkhole: { 'ads.example': 'landing.example' }, stub_ipv4: {}, forward_zones: [] } });
  await f.click('確認して適用');
  assert.equal(f.writes.length, 0);
  assert.equal(f.notices.at(-1).message, '「ads.example」のリダイレクト先には、100.64.0.250 のような IPv4 アドレスを入力してください。');
});

test('a name both blocked and redirected is caught before it is sent', async () => {
  const f = await dnsEditor({ lang: 'ja', policy: { deny: ['Ads.Example.'], sinkhole: { 'ads.example': '100.64.0.250' }, stub_ipv4: {}, forward_zones: [] } });
  await f.click('確認して適用');
  assert.equal(f.writes.length, 0);
  assert.match(f.notices.at(-1).message, /ブロックとリダイレクトの両方に入っています。どちらか一方にしてください。/);
});

test('the server\'s DNS refusals are said in Japanese, and the read-only ECH line is a state', async () => {
  const c = vm.createContext({ bl: (x) => x.ja || x.en });
  vm.runInContext(dns, c);
  assert.equal(c.dnsRefusal({ status: 400, body: { error: 'sinkhole "ads.example": "landing" is not a valid IPv4 address' } }), 'リダイレクト先「landing」は、IPv4 アドレスではありません。');
  assert.equal(c.dnsRefusal({ status: 403, body: { error: 'admin permission admin.dns.write is required' } }), 'この操作をする権限がありません。DNS フィルターは、テナントに入っていないオペレーターが管理します。');
  assert.equal(c.dnsReadFailure(503), 'この DSSE Edge では、DNS フィルターが動いていません。');
  const f = await dnsEditor({ lang: 'ja', deployment: false, policy: { deny: [], sinkhole: {}, stub_ipv4: {}, ech_strip: true, forward_zones: [] } });
  assert.ok(all(f.root).some((n) => n.text === 'サイト名の暗号化（ECH）を無効にする：オン'));
  assert.doesNotMatch(dns, /this node's resolver|the company that runs this service/);
});

function saasForm({ lang = 'en', rule, answer }) {
  const fields = {}, toasts = [], requests = [];
  let submit;
  const c = vm.createContext({ bl: (x) => x[lang] || x.en,
    uiField: (spec) => { const f = { spec, el: {}, value: spec.value, get() { return this.value; }, focus() {}, setError(m) { this.error = m; } }; fields[spec.name] = f; return f; },
    el: (tag, props) => { const x = { ...props, addEventListener: (_e, fn) => { x.click = fn; } }; if (tag === 'button' && !submit) submit = x; return x; },
    uiModal: () => ({ close() {} }), uiToast: (m, k) => toasts.push({ m, k }),
    apiFetch: async (method, path, body) => { requests.push(body); return answer || { ok: true }; } });
  vm.runInContext(saas + '\nrenderTenantRestrictionView=()=>{};', c);
  c.openTrForm({}, rule);
  return { c, fields, toasts, requests, save: () => submit.click() };
}

test('Microsoft 365 says it needs the directory ID, and a malformed one is caught before it is sent', async () => {
  const f = saasForm({ lang: 'ja', rule: { provider: 'microsoft_365', managed: true, active: false } });
  assert.match(f.fields.enforce.spec.hint, /管理元の Entra ディレクトリ ID を設定しておく必要があります/);
  f.fields.context_tenant_id.value = 'contoso.onmicrosoft.com';
  await f.save();
  assert.equal(f.requests.length, 0);
  assert.match(f.fields.context_tenant_id.error, /00000000-0000-0000-0000-000000000000 のような形で入力してください/);
});

test('the SaaS refusals are said in the reader\'s words', async () => {
  const f = saasForm({ lang: 'ja', rule: { provider: 'microsoft_365', managed: true, active: false },
    answer: { ok: false, status: 400, body: { error: 'configure allowed values and the required context tenant before enabling' } } });
  f.fields.enforce.value = true;
  await f.save();
  assert.equal(f.toasts.at(-1).m, '有効にするには、許可する Microsoft 365 のテナントと、管理元の Entra ディレクトリ ID の両方を設定してください。');
  const c = f.c;
  assert.match(c.trSaveError({ provider: 'microsoft_365' }, 'context tenant must be a Microsoft Entra directory ID', 400), /のような形で入力してください/);
  assert.equal(c.trSaveError({ provider: 'openai_chatgpt' }, 'anything', 403), 'この操作をする権限がありません。');
  assert.doesNotMatch(saas, /"HTTP " \+ r\.status/);
});

test('Configure is offered only to a reader who may change the restriction', async () => {
  for (const [permissions, offered] of [[['admin.swg.read'], false], [['admin.swg.read', 'admin.swg.write'], true]]) {
    const host = el('div');
    const c = vm.createContext({ el, bl: (x) => x.en, idpSession: { permissions }, freshRender: () => () => true, uiState() {},
      uiBadge: (text) => el('span', { text }), document: { createTextNode: (t) => ({ text: t }) },
      apiFetch: async () => ({ ok: true, status: 200, body: { rules: [{ provider: 'google_workspace', managed: true, active: false }] } }) });
    vm.runInContext(saas, c);
    await c.loadTenantRestriction(host, el('main'));
    assert.equal(all(host).some((n) => n.tag === 'button' && n.text === 'Configure'), offered, String(permissions));
  }
});

test('the AI usage range is in the tenant\'s clock and the reader\'s language', () => {
  const calls = [];
  const c = vm.createContext({ el, bl: (x) => x.ja || x.en, window: { dsseFormatTime: (v, opts) => { calls.push(opts); return (opts && 'timeZoneName' in opts ? 'NOZONE:' : 'ZONE:') + v; } } });
  vm.runInContext(ai, c);
  const note = c.aiUsageCoverageNote({ from: '2026-12-05T00:00:00Z', to: '2026-12-12T00:00:00Z', truncated: true });
  assert.equal(note.children[0].text, 'NOZONE:2026-12-05T00:00:00Z〜ZONE:2026-12-12T00:00:00Z');
  assert.equal(note.children[1].text, '。件数の上限に達したため、これより前の利用は含まれていません。');
  assert.doesNotMatch(ai, /uiCoverageNote\(/);
  assert.doesNotMatch(ai, /through the SSE/);
});

test('a corporate user on a personal AI account is marked as possible shadow AI', () => {
  const c = vm.createContext({ el, bl: (x) => x.en });
  vm.runInContext(ai, c);
  assert.equal(c.aiPersonalAccount('someone@gmail.com'), true);
  assert.equal(c.aiPersonalAccount('Someone@Outlook.com'), true);
  assert.equal(c.aiPersonalAccount('alice@corp.example'), false);
  assert.equal(c.aiPersonalAccount('google-oauth2|123'), false);
  assert.match(ai, /a\.identity_type === "user_personal" \|\| aiPersonalAccount\(aiEmail\) \|\| aiPersonalAccount\(a\.ai_account\)/);
});
