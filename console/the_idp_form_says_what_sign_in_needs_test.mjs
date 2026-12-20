import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// IdP integration, found writing its help: "Verified domains (optional)" is required (with none, every sign-in is
// refused while the connection test passes); "Use PKCE" changed nothing (every sign-in uses PKCE); deleting the
// default provider was refused in English; the server's refusals and the test's endpoint names reached a Japanese
// screen as they came.
const source = readFileSync(new URL('./idp.js', import.meta.url), 'utf8');

function fixture(lang = 'ja') {
  const calls = [], states = [], toasts = [], modals = [], fields = {}, confirms = [];
  function el(tag, attrs = {}, children = []) {
    let text = attrs.text || '';
    const n = {tag, attrs, children: [], disabled: Object.hasOwn(attrs, 'disabled') && attrs.disabled != null, value: attrs.value || '',
      appendChild(c) { if (c != null) { if (typeof c !== 'object') c = el('text', {text: String(c)}); this.children.push(c); } return c; },
      removeChild(c) { this.children.splice(this.children.indexOf(c), 1); return c; },
      addEventListener(e, fn) { attrs['on' + e] = fn; }, click() { return (attrs.onclick || attrs.onClick)?.(); },
      getAttribute(k) { return attrs[k]; }, setAttribute(k, v) { attrs[k] = v; },
      querySelector(s) { return this.querySelectorAll(s)[0] || null; },
      querySelectorAll(s) { const tags = s.split(','); return this.children.flatMap(c => [c, ...c.querySelectorAll('*')]).filter(c => s === '*' || tags.includes(c.tag) || (s.startsWith('[') && Object.hasOwn(c.attrs, s.slice(1, -1)))); },
    };
    Object.defineProperty(n, 'textContent', {get() { return text + this.children.map(c => c.textContent).join(''); }, set(v) { text = String(v); this.children = []; }});
    Object.defineProperty(n, 'innerHTML', {set() { n.textContent = ''; }});
    for (const c of [children].flat(Infinity)) n.appendChild(c);
    return n;
  }
  const context = vm.createContext({el, bl: b => b[lang], document: {createTextNode: s => el('text', {text: s})}, window: {dsseFormatTime: s => s},
    apiFetch: async (method, path, body) => { calls.push({method, path, body}); return {ok: true, status: 200, body: {...body}}; },
    uiState: (host, state, message, retry) => { host.innerHTML = ''; states.push({state, message, retry}); },
    freshRender: host => { const n = (host.seq || 0) + 1; host.seq = n; return () => host.seq === n; },
    uiToast: (message, kind) => toasts.push({message, kind}), uiBadge: (text, kind) => el('span', {text, 'data-kind': kind}),
    uiField: spec => {
      const input = el('input', {value: spec.value ?? ''}); let error = '';
      const get = () => spec.type === 'checkbox' ? !!input.value : String(input.value).trim();
      const f = {spec, input, el: el('div', {}, [input]), get, validate: () => { error = (!get() && spec.required ? 'required' : spec.validate?.(get()) || ''); return !error; }, focus() {}, setError: v => { error = v; }, error: () => error};
      fields[spec.name] = f; return f;
    },
    uiModal: spec => { const m = {spec, el: el('div', {}, [spec.body, spec.footer]), closed: false, close() { this.closed = true; spec.onClose?.(); }}; modals.push(m); return m; },
    uiConfirm: async spec => { confirms.push(spec); return true; },
  });
  vm.runInContext(source, context);
  const content = el('div'); content.__idpAnchor = {isConnected: true}; content.contains = () => true;
  return {context, content, calls, states, toasts, modals, fields, confirms, el};
}
const conn = {idp_id: 'corp', tenant_id: 'tenant', type: 'oidc', issuer: 'https://idp.test', authorization_endpoint: 'https://idp.test/auth', client_id: 'client', domain_mode: 'email_domain', verified_domains: ['example.test']};
const button = (n, text) => n.querySelectorAll('button').find(b => b.textContent === text);
function newForm(f) {
  f.content.__idpTenant = 'tenant'; f.context.openIdpForm(f.content);
  f.fields.id.input.value = 'corp'; f.fields.issuer.input.value = 'https://idp.test'; f.fields.authz.input.value = 'https://idp.test/auth'; f.fields.client.input.value = 'client';
  return f.modals.at(-1);
}

test('the form asks for at least one verified domain, and only domains, before it sends anything', async () => {
  const f = fixture(); const m = newForm(f);
  assert.equal(f.fields.domains.spec.required, true);
  assert.equal(f.fields.domains.spec.label, '検証済みドメイン');
  assert.match(f.fields.domains.spec.hint, /これらのドメインのユーザーだけ/);
  for (const [value, want] of [['', 'required'], [' , ', 'ドメインを1つ以上入力してください。'], ['alice@example.test', 'example.com のように、ドメインだけをカンマで区切って入力してください。'], ['https://example.test', 'example.com のように、ドメインだけをカンマで区切って入力してください。'], ['example.test corp.example.test', 'example.com のように、ドメインだけをカンマで区切って入力してください。']]) {
    f.fields.domains.input.value = value;
    await button(m.el, 'IdP を追加').click();
    assert.equal(f.calls.length, 0, value);
    assert.equal(f.fields.domains.error(), want, value);
  }
  f.fields.domains.input.value = 'Example.test, corp.example.test, example.test';
  await button(m.el, 'IdP を追加').click();
  const posts = f.calls.filter(c => c.method === 'POST');
  assert.equal(posts.length, 1);
  assert.deepEqual(Array.from(posts[0].body.verified_domains), ['example.test', 'corp.example.test']);
});

test('there is no PKCE control; the stored value is sent back unchanged', async () => {
  assert.doesNotMatch(source, /PKCE を使う|Use PKCE/);
  const f = fixture(); const m = newForm(f); f.fields.domains.input.value = 'example.test';
  assert.equal(f.fields.pkce, undefined);
  await button(m.el, 'IdP を追加').click();
  assert.equal(f.calls.find(c => c.method === 'POST').body.use_pkce, false);
  const g = fixture(); g.content.__idpTenant = 'tenant'; g.context.openIdpForm(g.content, {...conn, use_pkce: true});
  await button(g.modals.at(-1).el, '保存').click();
  assert.equal(g.calls.find(c => c.method === 'POST').body.use_pkce, true);
  assert.equal(g.modals.at(-1).closed, true);
});

function list(f, connections, defaultID) {
  const host = f.el('div'); f.content.appendChild(host);
  host.__idpContent = f.content; host.__idpAdd = f.el('button'); host.__idpCallbacks = f.el('div');
  f.context.apiFetch = async (method, path) => ({ok: true, status: 200, body: path === '/admin/tenant' ? {tenant_id: 'tenant'} : {connections, default_idp_id: defaultID, callback_urls: []}});
  return host;
}

test('the default provider cannot be deleted while there are others, and the row says why', async () => {
  const f = fixture(); const other = {...conn, idp_id: 'other'};
  const host = list(f, [conn, other], 'corp'); await f.context.renderIdPList(host);
  const del = id => host.querySelectorAll('button').find(b => b.attrs['data-idp-delete'] === id);
  assert.equal(del('corp').disabled, true);
  assert.equal(del('corp').attrs.title, 'ほかの IdP があるあいだは、既定の IdP を削除できません。先に別の IdP を既定にしてください。');
  assert.equal(del('other').disabled, false);
  const g = fixture(); const alone = list(g, [conn], 'corp'); await g.context.renderIdPList(alone);
  assert.equal(alone.querySelectorAll('button').find(b => b.attrs['data-idp-delete'] === 'corp').disabled, false);
});

test('a refusal is said in the reader\'s words, and the server\'s sentence is kept only as the tooltip', async () => {
  const raw = 'cannot delete the default IdP "corp" while others exist; set a new default first';
  const f = fixture(); const host = list(f, [conn], 'corp'); f.context.renderIdPList = async () => {};
  f.context.apiFetch = async () => ({ok: false, status: 400, body: {error: raw}});
  await f.context.idpRowChange(conn, host, true);
  assert.equal(f.content.__idpNotice, 'ほかの IdP があるあいだは、既定の IdP を削除できません。先に別の IdP を既定にしてください。');
  assert.equal(f.content.__idpNoticeDetail, raw);
  for (const [reply, want] of [
    [{ok: false, status: 403, body: {error: 'admin permission admin.idp.write is required'}}, 'IdP の設定を変更する権限がありません。'],
    [{ok: false, status: 403, body: {error: '"tenant_x" has not delegated its management to the operator, so admin permission admin.idp.write is not yours inside it.'}}, 'このテナントから運用を任されていないため、変更できません。'],
    [{ok: false, status: 400, body: {error: 'issuer must be an https URL: what is read from it decides where a client secret is sent'}}, 'https:// で始まる URL を入力してください。'],
    [{ok: false, status: 400, body: {error: 'decode idp connection: unexpected EOF'}}, '入力した内容を受け付けませんでした。内容を確かめてください。'],
    [{ok: false, status: 500, body: {error: 'identity provider settings could not be saved'}}, 'IdP の設定を保存できませんでした。しばらくしてから、もう一度試してください。'],
    [{ok: false, status: 502}, 'IdP の変更が反映されたかどうか、確かめられませんでした。すでに反映されている可能性があります。再読み込みしてから、もう一度試してください。'],
  ]) {
    const g = fixture(); const m = newForm(g); g.fields.domains.input.value = 'example.test';
    g.context.apiFetch = async () => reply;
    await button(m.el, 'IdP を追加').click();
    const shown = m.el.querySelectorAll('*').find(n => n.attrs.role === 'alert');
    assert.equal(shown.textContent, want);
    assert.doesNotMatch(shown.textContent, /admin\.idp|HTTP|Error/);
    assert.equal(m.closed, false);
  }
});

test('a list the role may not read says so, without "Error:" or a permission name', async () => {
  const f = fixture(); const host = list(f, [], '');
  f.context.apiFetch = async (method, path) => path === '/admin/tenant' ? {ok: true, status: 200, body: {tenant_id: 'tenant'}} : {ok: false, status: 403, body: {error: 'admin permission admin.idp.read is required'}};
  await f.context.renderIdPList(host);
  assert.equal(f.states.at(-1).state, 'error');
  assert.equal(f.states.at(-1).message, 'IdP の設定を見る権限がありません。');
  const g = fixture(); const other = list(g, [], '');
  g.context.apiFetch = async () => ({ok: true, status: 200, body: {}});
  await g.context.renderIdPList(other);
  assert.equal(g.states.at(-1).message, 'IdP の設定を読み込めませんでした。もう一度試してください。');
});

test('a provider without verified domains is marked in the list', async () => {
  const f = fixture(); const host = list(f, [{...conn, verified_domains: []}], 'corp');
  await f.context.renderIdPList(host);
  const badge = host.querySelectorAll('span').find(n => n.attrs['data-kind'] === 'warn');
  assert.equal(badge?.textContent, '未設定（誰もサインインできません）');
});

test('the endpoints a test finds different are named as the form names them', () => {
  for (const [lang, want] of [['ja', '発行者は一致しましたが、次の設定が IdP の設定情報と異なります：トークンエンドポイント、JWKS の URL'], ['en', "The issuer matches; these differ from the provider's: Token endpoint, JWKS URI"]]) {
    const f = fixture(lang);
    assert.equal(f.context.idpCheckDetail({name: 'discovery', code: 'issuer_matches', differ: ['token_endpoint', 'jwks_uri'], detail: 'x'}), want);
  }
});

test('a failed connection test is reported in the reader\'s words', async () => {
  for (const [reply, want] of [
    [{ok: false, status: 404, body: {error: 'idp connection not found'}}, 'この IdP は見つかりませんでした。一覧を再読み込みしてください。'],
    [{ok: false, status: 503, body: {error: 'identity provider settings cannot be read'}}, '接続テストを実行できませんでした。もう一度試してください。'],
    [{ok: true, status: 200, body: {ok: 'yes'}}, '接続テストの結果を読み込めませんでした。もう一度試してください。'],
  ]) {
    const f = fixture(); f.context.apiFetch = async () => reply;
    await f.context.testIdp(conn);
    assert.equal(f.toasts.at(-1).message, want);
    assert.equal(f.toasts.at(-1).kind, 'err');
  }
});
