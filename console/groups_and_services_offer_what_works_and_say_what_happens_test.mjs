// Groups & Services, found writing the help (0.5.2): read-only roles saw Add, Edit and Delete and met refusals
// ("HTTP 403"); "Mark as sensitive (extra protection)" protects nothing; an auto-include range was not checked and
// one the server cannot read matched nothing; an OS and a range together matched nothing; the built-in groups said
// "Bypassed" as a fact for groups the rules decide; a connector's rename hint called it a device; deleting a service
// said nothing of what its rules then do.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('./assets.js', import.meta.url), 'utf8');

function el(tag, props = {}, children = []) {
  const n = { tag, ...props, style: {}, children: [], handlers: {},
    appendChild(c) { if (c != null) this.children.push(c); return c; },
    addEventListener(ev, fn) { this.handlers[ev] = fn; }, setAttribute() {}, querySelector() { return el('select'); } };
  if (typeof props.onClick === 'function') n.handlers.click = props.onClick;
  Object.defineProperty(n, 'innerHTML', { set() { this.children = []; }, get() { return ''; } });
  for (const c of [children].flat(Infinity)) if (c != null) n.appendChild(c);
  return n;
}
const all = (n) => (Array.isArray(n) ? n.flatMap(all) : n && typeof n === 'object' ? [n, ...(n.children || []).flatMap(all)] : []);
const texts = (n) => all(n).map((x) => x.text).filter((t) => typeof t === 'string');

const endpoints = [
  { id: 'srv', alias: 'DB', kind: 'network', address: '10.0.0.5', source: 'manual' },
  { id: 'conn', alias: 'Tokyo connector', kind: 'steered_device', connector: true, source: 'enrolled' },
];
const groups = [{ id: 'grp-1', alias: 'Servers', tier0: true, static_members: ['srv', 'gone'] }];
const services = [{ id: 'svc-1', alias: 'PostgreSQL', ports: [{ protocol: 'tcp', port: 5432 }] }];
const catalog = [{ name: 'm365_optimize', category: 'optimize', axis: 'bypass', patterns: ['*.sharepoint.com'] },
  { name: 'openai', category: 'ai', axis: 'decrypt', patterns: ['chatgpt.com'] }];

function fixture({ lang = 'en', permissions = null, refuse = null } = {}) {
  const toasts = [], modals = [], fields = [], confirms = [], posts = [], deletes = [];
  const context = vm.createContext({
    idpSession: permissions ? { permissions } : null,
    el, bl: (x) => x[lang] || x.en, uiState() {}, freshRender: () => () => true,
    uiBadge: (text) => el('badge', { text }),
    uiToast: (message, kind) => toasts.push({ message, kind }),
    uiModal: (opts) => { modals.push(opts); return { close() {} }; },
    uiConfirm: async (opts) => { confirms.push(opts); return true; },
    uiRestrictionRefusal: () => null,
    uiField: (spec) => { const f = { spec, value: spec.value == null ? '' : spec.value, el: el('div'), get() { return typeof this.value === 'string' ? this.value.trim() : this.value; },
      validate() { const v = this.get(); if (spec.required && v === '') return false; const m = spec.validate ? spec.validate(v) : ''; this.error = m; return !m; }, focus() {}, setError(m) { this.error = m; } };
      fields.push(f); return f; },
    document: { createTextNode: (t) => t },
    apiFetch: async (method, path, body) => {
      if (method === 'GET' && path === '/admin/assets/endpoints') return { ok: true, status: 200, body: endpoints };
      if (method === 'GET' && path === '/admin/assets/groups') return { ok: true, status: 200, body: groups };
      if (method === 'GET' && path === '/admin/assets/services') return { ok: true, status: 200, body: services };
      if (method === 'GET' && path === '/admin/catalog-groups') return { ok: true, status: 200, body: { groups: catalog } };
      if (method === 'GET' && path.startsWith('/admin/effective-policy')) return { ok: true, status: 200, body: {} };
      if (method === 'POST') { posts.push({ path, body }); return refuse || { ok: true, status: 200, body: { ...body, id: body.id || 'new' } }; }
      if (method === 'DELETE') { deletes.push(path); return refuse || { ok: true, status: 200, body: {} }; }
      throw new Error('unexpected ' + method + ' ' + path);
    },
  });
  vm.runInContext(source, context);
  const field = (name) => fields.filter((f) => f.spec.name === name).at(-1);
  return { context, toasts, modals, fields, field, confirms, posts, deletes };
}
const settle = () => new Promise((r) => setImmediate(r));
async function tab(f, which) {
  const section = el('section');
  await f.context[which](section);
  await settle(); await settle();
  return section;
}
const buttons = (section) => all(section).filter((n) => n.tag === 'button').map((n) => n.text);

test('a read-only role sees the catalog without a control the server refuses; an administrator has them', async () => {
  const reader = fixture({ permissions: ['admin.endpoints.read'] });
  assert.deepEqual(buttons(await tab(reader, 'renderEndpointsSection')), []);
  assert.deepEqual(buttons(await tab(reader, 'renderGroupsSection')), ['Members']);
  assert.deepEqual(buttons(await tab(reader, 'renderServicesSection')), []);
  const admin = fixture({ permissions: ['admin.endpoints.read', 'admin.endpoints.write'] });
  assert.deepEqual(buttons(await tab(admin, 'renderEndpointsSection')), ['+ Add server', 'Edit', 'Remove', 'Rename']);
  assert.deepEqual(buttons(await tab(admin, 'renderGroupsSection')), ['+ Create group', 'Edit', 'Members', 'Delete']);
  assert.deepEqual(buttons(await tab(admin, 'renderServicesSection')), ['+ Add service', 'Edit', 'Delete']);
});

test('the sensitive mark says it is only a mark', async () => {
  const f = fixture({ lang: 'ja', permissions: ['*'] });
  f.context.openGroupForm(el('section'), endpoints, groups[0]);
  assert.equal(f.field('tier0').spec.label, '機密の印を付ける');
  assert.equal(f.field('tier0').spec.hint, 'この画面とルールの画面に印が出るだけで、通信の扱いは変わりません。');
  assert.doesNotMatch(source, /機密として扱う（保護を強化）|Mark as sensitive \(extra protection\)/);
});

test('a removed member is said to be removed, not shown as a bare id', () => {
  const f = fixture({ lang: 'ja', permissions: ['*'] });
  f.context.openGroupForm(el('section'), endpoints, groups[0]);
  assert.ok(texts(f.modals.at(-1).body).includes('gone（削除済み）'));
});

test('an auto-include range must be one the server reads, and not beside an OS', async () => {
  for (const [range, ok] of [['10.0.0.0/24', true], ['2001:db8::/32', true], ['10.0.0.0', false], ['10.0.0.0/33', false], ['10.0.0.256/24', false], ['office', false]]) {
    assert.equal(fixture().context.assetCIDR(range), ok, range);
  }
  const f = fixture({ lang: 'ja', permissions: ['*'] });
  f.context.openGroupForm(el('section'), endpoints, null);
  f.field('alias').value = 'Office';
  f.field('subnet').value = '10.0.0.0/33';
  await f.modals.at(-1).footer.at(-1).handlers.click();
  assert.equal(f.posts.length, 0);
  assert.match(f.field('subnet').error, /10\.0\.0\.0\/24 のような形/);
  f.field('subnet').value = '10.0.0.0/24';
  f.field('plat').value = 'windows';
  await f.modals.at(-1).footer.at(-1).handlers.click();
  assert.equal(f.posts.length, 0);
  assert.match(f.field('subnet').error, /どちらか一方だけ/);
  f.field('plat').value = '';
  await f.modals.at(-1).footer.at(-1).handlers.click();
  assert.equal(f.posts.length, 1);
  assert.equal(f.posts[0].body.dynamic.subnet, '10.0.0.0/24');
});

test('built-in groups say the recommended treatment, not a state', async () => {
  const f = fixture({ lang: 'ja', permissions: ['*'] });
  const section = await tab(f, 'renderGroupsSection');
  const shown = texts(section);
  assert.ok(shown.includes('傍受しないことを推奨') && shown.includes('傍受することを推奨'), shown.join(' | '));
  assert.ok(shown.includes('通話・同期'));
  assert.ok(!shown.includes('傍受しない') && !shown.includes('傍受する'));
});

test('a connector is renamed as a connector', () => {
  const f = fixture({ lang: 'ja', permissions: ['*'] });
  f.context.openEndpointForm(el('section'), endpoints[1]);
  const hint = texts(f.modals.at(-1).body).join('');
  assert.match(hint, /このコネクターは、登録したときに自動で追加されました/);
  assert.doesNotMatch(hint, /この端末は/);
});

test('deleting a service says what the rules that use it then do', async () => {
  const f = fixture({ lang: 'ja', permissions: ['*'] });
  await f.context.removeService(services[0], el('section'));
  assert.match(f.confirms[0].body, /許可のルールは一致しなくなり、拒否や本人確認のルールはすべてのポートに適用されるようになります/);
});

test('a refusal is said in the reader\'s words, never as a bare status', async () => {
  const f = fixture({ lang: 'ja', permissions: ['*'], refuse: { ok: false, status: 403, body: { error: 'admin permission admin.endpoints.write is required' } } });
  await f.context.removeService(services[0], el('section'));
  assert.equal(f.toasts.at(-1).message, 'この操作をする権限がありません。');
  const en = fixture({ lang: 'en' });
  assert.equal(en.context.assetsRefusal({ status: 400, body: { error: 'alias is not allowed' } }), 'alias is not allowed');
  assert.equal(en.context.assetsReadFailure({ status: 503 }), 'The list could not be loaded.');
  assert.doesNotMatch(source, /uiToast\("HTTP "|\|\| \("HTTP " \+ r\.status\)|String\(e\)/);
});
