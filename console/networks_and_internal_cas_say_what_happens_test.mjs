// Networks and Internal site certificates, found writing the help (0.5.2). Networks: a subnet the routing cannot read
// was saved; deleting a network said the sites lost it, while they keep it and it reaches nothing; a refused delete
// read "could not be confirmed"; the description said everything else selects a network. Internal site certificates:
// read-only roles were offered Add and Remove; the server's English reached the Japanese screen; the English removal
// warning said "gateway".
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const networks = readFileSync(new URL('./networkzones.js', import.meta.url), 'utf8');
const internalcas = readFileSync(new URL('./internalcas.js', import.meta.url), 'utf8');

function el(tag, props = {}, children = []) {
  const n = { tag, props, ...props, style: {}, children: [], isConnected: true,
    appendChild(c) { if (c != null) this.children.push(c); return c; }, append(...cs) { cs.forEach((c) => this.appendChild(c)); },
    addEventListener() {}, setAttribute() {}, querySelectorAll() { return []; } };
  Object.defineProperty(n, 'innerHTML', { set() { this.children = []; }, get() { return ''; } });
  for (const c of [children].flat(Infinity)) if (c != null) n.appendChild(c);
  return n;
}
const all = (n) => (Array.isArray(n) ? n.flatMap(all) : n && typeof n === 'object' ? [n, ...(n.children || []).flatMap(all)] : []);
const texts = (n) => all(n).map((x) => x.text).filter((t) => typeof t === 'string');

function networksContext(lang, extra = {}) {
  const c = vm.createContext({ bl: (x) => x[lang] || x.en, el, ...extra });
  vm.runInContext(networks, c);
  return c;
}

test('a subnet must be one the routing reads', () => {
  const c = networksContext('ja');
  for (const [v, ok] of [['10.20.0.0/16', true], ['fd00::/8', true], ['10.20.0.0', false], ['10.20.0.0/40', false], ['10.20.300.0/24', false], ['tokyo', false]]) assert.equal(c.nzCIDR(v), ok, v);
  let spec;
  c.uiField = (s) => { if (s.name === 'cidrs') spec = s; return { el: el('div'), validate() { return true; }, get() { return ''; }, focus() {} }; };
  c.uiModal = () => ({ close() {} }); c.baseForPlane = () => ''; c.localStorage = { getItem: () => '' };
  c.openNetworkForm({ __renderSeq: 1 });
  assert.equal(spec.validate('10.20.0.0/16, 10.30.0.0/16'), '');
  assert.match(spec.validate('10.20.0.0/16, 10.30.0.0'), /サブネットとして読めないものがあります：10\.30\.0\.0。/);
});

test('the description names only sites as choosing a network', () => {
  assert.match(networks, /ネットワークはここで一度だけ定義し、サイトではその中から選びます。/);
  assert.doesNotMatch(networks, /サイトなどでは/);
});

function deleteDialog({ lang = 'ja', sites, answer }) {
  let modal, confirm;
  const c = networksContext(lang, {
    idpSession: null, operateTenant: 'tenant_b', answeringForTheDeployment: () => false, baseForPlane: () => '', localStorage: { getItem: () => '' },
    uiToast() {}, uiModal: (spec) => { modal = spec; return { close() {} }; },
    apiFetch: async () => answer,
  });
  const origEl = c.el;
  c.el = (tag, props, children) => { const n = origEl(tag, props, children); if (tag === 'button' && props && props.class && props.class.includes('ui-btn-danger')) confirm = n; return n; };
  return { c, run: async () => { await c.nzDeleteNetwork({ id: 'net-1', name: 'Office', tenant_id: 'tenant_b' }, { __renderSeq: 1 }, '', sites); return { modal, confirm }; } };
}

test('deleting a network in use says the sites keep it and it reaches nothing', async () => {
  const { run } = deleteDialog({ sites: ['HQ', 'Osaka'], answer: { ok: true, status: 200, body: { deleted: 'net-1' } } });
  const { modal } = await run();
  const said = texts(modal.body).join('\n');
  assert.match(said, /このネットワークを使っているサイト（HQ、Osaka）では、削除したあとも「ネットワーク」に残りますが、どのアドレスにも届かなくなります。先にサイトから外してください。/);
  assert.doesNotMatch(networks, /サイトからも外れます|lose the binding/);
  const unused = await deleteDialog({ sites: [], answer: {} }).run();
  assert.equal(texts(unused.modal.body).join(''), '「Office」を削除します。');
});

test('a refused network delete is a refusal, not an outcome that could not be confirmed', async () => {
  const { run } = deleteDialog({ sites: [], answer: { ok: false, status: 403, body: { error: 'This definition has no organization: it predates per-organization Networks and only the deployment operator can change or remove it.' } } });
  const { modal, confirm } = await run();
  await confirm.onclick();
  const notice = modal.body.at(-1);
  assert.equal(notice.textContent, 'このネットワークはどのテナントにも属さない古い定義のため、変更や削除はオペレーターだけが行えます。');
  assert.equal(confirm.disabled, false, 'the refusal changed nothing, so the delete can be asked again');
});

test('a failed network read is said in words', () => {
  const c = networksContext('ja');
  assert.equal(c.nzReadFailure({ status: 503 }), 'ネットワークの一覧か、それを使っているサイトを読み込めませんでした。');
  assert.doesNotMatch(networks, /uiState\(section, "error", String\(e\)/);
});

async function renderCAs({ lang = 'en', permissions }) {
  const cert = '-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----';
  const content = el('main');
  const c = vm.createContext({ bl: (x) => x[lang] || x.en, el, idpSession: permissions ? { permissions } : null,
    freshRender: () => () => true, uiState: (host, kind, message) => { host.state = { kind, message }; }, window: {}, crypto: { randomUUID: () => 'x' },
    apiFetch: async (_m, path) => path === '/admin/tenant' ? { ok: true, status: 200, body: { tenant_id: 't' } }
      : { ok: true, status: 200, body: { internal_cas: [{ id: 'ica-1', tenant_id: 't', name: 'Corp', certificate_pem: cert }] } } });
  vm.runInContext(internalcas, c);
  await c.renderInternalCAsView(content);
  return { c, content };
}

test('internal site certificates offer Add and Remove only to a reader who may change them', async () => {
  const reader = await renderCAs({ permissions: ['admin.policy.read'] });
  assert.deepEqual(all(reader.content).filter((n) => n.tag === 'button').map((n) => n.text), ['Reload']);
  assert.ok(texts(reader.content).includes('Corp'), 'the list is still shown');
  const admin = await renderCAs({ permissions: ['admin.policy.read', 'admin.policy.write'] });
  assert.deepEqual(all(admin.content).filter((n) => n.tag === 'button').map((n) => n.text), ['Reload', 'Remove', 'Add']);
});

test('internal CA refusals are said in Japanese; the English says DSSE Edge', () => {
  const c = vm.createContext({ bl: (x) => x.ja || x.en });
  vm.runInContext(internalcas, c);
  assert.equal(c.internalCARefusal({ status: 400, body: { error: "this is not a certificate authority; paste the authority that issued the site's certificate" } }),
    'これは CA の証明書ではありません。社内サイトの証明書を発行した CA の証明書を貼り付けてください。');
  assert.equal(c.internalCARefusal({ status: 404, body: { error: 'no such authority in this organization' } }), 'この CA は見つかりませんでした。一覧を再読み込みしてください。');
  assert.equal(c.internalCARefusal({ status: 403, body: { error: 'something' } }), 'この操作をする権限がありません。');
  assert.doesNotMatch(internalcas, /every gateway/);
  assert.match(internalcas, /on every DSSE Edge/);
});
