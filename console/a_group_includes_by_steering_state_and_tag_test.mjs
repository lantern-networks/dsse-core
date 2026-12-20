// Groups & Services: a group includes, automatically, what matches its steering state (steered devices, or servers and
// other destinations that are not steered) and what carries a tag, besides an OS and an address range (0.5.2). Tags
// are given to servers in their own form. A steering state with the other kind's condition matches nothing: it is
// refused here, and the server's refusal of it is said on the same field. The server decides who is in the group.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const GROUPS = '/admin/assets/groups';
const SERVICES = '/admin/assets/services';

function fixture({ groups = [], services = [], endpoints = [], lang = 'en' } = {}) {
  const store = { [GROUPS]: structuredClone(groups), [SERVICES]: structuredClone(services) };
  const server = { applyWrites: true, unreachable: false, refuse: '', code: '', keepAs: '' };
  const posts = [], toasts = [], modals = [], fields = [];
  function el(tag, props = {}, children = []) {
    const node = { tag, ...props, style: {}, children: [], handlers: {}, disabled: false,
      appendChild(child) { if (child == null) return; if (typeof child === 'object') child.parent = this; this.children.push(child); },
      addEventListener(event, handler) { this.handlers[event] = handler; },
      setAttribute() {}, querySelector: () => el('select') };
    if (typeof props.onClick === 'function') node.handlers.click = props.onClick;
    Object.defineProperty(node, 'innerHTML', { set() { this.children = []; } });
    for (const child of [children].flat(Infinity)) node.appendChild(child);
    return node;
  }
  const uiField = (spec) => {
    const input = el(spec.type === 'select' ? 'select' : 'input', { type: spec.type });
    if (spec.type === 'checkbox') input.checked = !!spec.value; else input.value = spec.value == null ? '' : String(spec.value);
    const f = { spec, input, error: '', el: el('div', {}, [input]),
      get: () => (spec.type === 'checkbox' ? input.checked : String(input.value).trim()),
      validate: () => { if (spec.required && f.get() === '') return false; const m = spec.validate ? spec.validate(f.get()) : ''; if (m) { f.error = m; return false; } return true; },
      focus() {}, setError(msg) { f.error = msg; } };
    fields.push(f);
    return f;
  };
  // An administrator who may change the catalog: the buttons are offered only to such a reader.
  const context = vm.createContext({
    idpSession: { permissions: ['admin.endpoints.read', 'admin.endpoints.write'] },
    el, uiField, bl: (x) => x[lang], uiState() {}, freshRender: () => () => true,
    uiBadge: (text) => el('span', { text }),
    uiToast: (message, kind) => toasts.push({ message, kind }),
    uiModal: (opts) => { const m = { ...opts, closed: false, close() { m.closed = true; } }; modals.push(m); return m; },
    uiConfirm: async () => true,
    document: { createTextNode: (text) => text },
    apiFetch: async (method, path, body) => {
      if (method === 'GET' && store[path]) return { ok: true, status: 200, body: structuredClone(store[path]) };
      if (method === 'GET' && path === '/admin/assets/endpoints') return { ok: true, status: 200, body: structuredClone(endpoints) };
      if (method === 'GET' && path === '/admin/catalog-groups') return { ok: true, status: 200, body: { groups: [] } };
      if (method === 'POST' && path === '/admin/assets/endpoints') {
        const sent = JSON.parse(JSON.stringify(body));
        posts.push({ path, body: sent });
        return { ok: true, status: 200, body: { ...sent, id: sent.id || 'ep-new' } };
      }
      if (method === 'POST' && store[path]) {
        const sent = JSON.parse(JSON.stringify(body));
        posts.push({ path, body: sent });
        if (server.unreachable) throw new TypeError('Failed to fetch');
        if (server.refuse) return { ok: false, status: 400, body: { error: server.refuse, code: server.code, field: 'dynamic' } };
        // As the catalog does: an empty id is a new object under a new id; an existing id is replaced whole.
        const stored = { ...sent, id: sent.id || 'new-' + posts.length };
        if (server.keepAs) stored.alias = server.keepAs; // a name in use is kept with "-2" added
        if (server.applyWrites) {
          const list = store[path];
          const at = list.findIndex((x) => x.id === stored.id);
          if (at >= 0) list[at] = stored; else list.push(stored);
        }
        return { ok: true, status: 200, body: structuredClone(stored) };
      }
      throw new Error('unexpected ' + method + ' ' + path);
    },
  });
  vm.runInContext(readFileSync(new URL('./assets.js', import.meta.url), 'utf8'), context);
  const nodes = (n) => (Array.isArray(n) ? n.flatMap(nodes) : n && typeof n === 'object' ? [n, ...n.children.flatMap(nodes)] : []);
  const section = el('section');
  const row = (name) => nodes(section).find((n) => n.tag === 'tr' && nodes(n).some((c) => c.tag === 'strong' && c.text === name));
  const button = (host, text) => nodes(host).find((n) => n.tag === 'button' && n.text === text);
  const modal = () => modals.at(-1);
  const field = (name) => fields.filter((f) => f.spec.name === name).at(-1);
  const box = (label) => nodes(modal().body).find((n) => n.tag === 'span' && n.text === label).parent.children[0];
  const save = () => modal().footer.at(-1).handlers.click();
  return { context, store, server, posts, toasts, section, nodes, row, button, modal, field, box, save };
}


const nightly = { id: 'grp-9', tenant_id: 't1', alias: 'Prod servers', dynamic: { steered: false, tag: 'prod' } };

test('the group form offers the steering state and a tag, and saves them as the server reads them', async () => {
  const f = fixture({ groups: [], endpoints: [] });
  await f.context.renderGroupsSection(f.section);
  await f.button(f.section, '+ Create group').handlers.click();
  assert.deepEqual(JSON.parse(JSON.stringify(f.field('steered').spec.options.map((o) => [o.value, o.label]))),
    [['', 'Any / off'], ['steered', 'Steered devices'], ['not_steered', 'Not steered (servers and other destinations)']]);
  f.field('alias').input.value = 'Steered Macs';
  f.field('steered').input.value = 'steered';
  f.field('plat').input.value = 'macos';
  await f.save();
  assert.deepEqual(f.posts.at(-1).body, { alias: 'Steered Macs', tier0: false, dynamic: { steered: true, platform: 'macos' } });

  await f.button(f.section, '+ Create group').handlers.click();
  f.field('alias').input.value = 'Prod servers';
  f.field('steered').input.value = 'not_steered';
  f.field('tag').input.value = ' prod ';
  await f.save();
  assert.deepEqual(f.posts.at(-1).body, { alias: 'Prod servers', tier0: false, dynamic: { steered: false, tag: 'prod' } });
});

test('a group\'s steering state and tag are listed in words and kept or cleared by an edit', async () => {
  for (const [lang, words] of [['en', 'Auto: not steered, tag prod'], ['ja', '自動：ステアリングの対象でない宛先、タグ「prod」']]) {
    const f = fixture({ groups: [nightly], lang });
    await f.context.renderGroupsSection(f.section);
    assert.ok(f.nodes(f.section).some((n) => n.text === words), words);
  }
  const f = fixture({ groups: [nightly] });
  await f.context.renderGroupsSection(f.section);
  await f.button(f.row('Prod servers'), 'Edit').handlers.click();
  assert.equal(f.field('steered').get(), 'not_steered');
  assert.equal(f.field('tag').get(), 'prod');
  f.field('steered').input.value = '';
  await f.save();
  assert.deepEqual(f.posts.at(-1).body.dynamic, { tag: 'prod' });
  assert.equal(f.context.dynamicSummary({ steered: true }), 'Auto: steered devices');
  assert.doesNotMatch(f.context.dynamicSummary({ steered: true }), /connected/);
});

test('a steering state with the other kind\'s condition is refused before it is sent', async () => {
  for (const [steering, other, value] of [['steered', 'subnet', '10.0.0.0/24'], ['not_steered', 'plat', 'windows']]) {
    const f = fixture({ lang: 'ja' });
    await f.context.renderGroupsSection(f.section);
    await f.button(f.section, '+ グループを作成').handlers.click();
    f.field('alias').input.value = 'x';
    f.field('steered').input.value = steering;
    f.field(other).input.value = value;
    await f.save();
    assert.deepEqual(f.posts, [], steering + ' with ' + other + ': nothing was sent');
    assert.match(f.field('steered').error, /この組み合わせには何も一致しません/);
  }
  const f = fixture();
  await f.context.renderGroupsSection(f.section);
  await f.button(f.section, '+ Create group').handlers.click();
  f.field('alias').input.value = 'x';
  f.field('tag').input.value = 'a, b';
  await f.save();
  assert.equal(f.posts.length, 0);
  assert.equal(f.field('tag').error, 'Enter one tag.');
});

test('the server\'s refusal of a steering state is said on that field, in both languages', async () => {
  for (const [lang, said] of [['en', 'the server sentence'], ['ja', /ステアリングの対象の端末にはアドレス範囲がなく/]]) {
    const f = fixture({ groups: [nightly], lang });
    f.server.refuse = 'the server sentence'; f.server.code = 'steering_state_conflict';
    await f.context.renderGroupsSection(f.section);
    await f.button(f.row('Prod servers'), lang === 'en' ? 'Edit' : '編集').handlers.click();
    await f.save();
    if (typeof said === 'string') assert.equal(f.field('steered').error, said); else assert.match(f.field('steered').error, said);
    assert.equal(f.field('subnet').error, '');
    assert.equal(f.modal().closed, false);
  }
});

test('a server is given tags in its form, separated by commas, and they are listed and searched', async () => {
  const f = fixture({ endpoints: [{ id: 'ep-db', tenant_id: 't1', alias: 'prod-db', kind: 'network', source: 'manual', address: '10.0.0.5', tags: ['prod'] },
    { id: 'enrolled-1', tenant_id: 't1', alias: 'alice-mac', kind: 'steered_device', source: 'enrolled', platform: 'macos', steered: true },
    { id: 'certpin-ep-1', tenant_id: 't1', alias: 'pinned.example', kind: 'network', source: 'cert_pin', address: 'pinned.example', tags: ['cert_pin'] }] });
  await f.context.renderEndpointsSection(f.section);
  assert.ok(f.nodes(f.row('prod-db')).some((n) => n.text === 'Tags: prod'));
  assert.ok(!f.nodes(f.row('pinned.example')).some((n) => /^Tags:/.test(n.text || '')), 'a marker the product keeps is not shown as a tag');
  await f.button(f.row('prod-db'), 'Edit').handlers.click();
  assert.equal(f.field('tags').get(), 'prod');
  f.field('tags').input.value = 'prod, DB, prod , ';
  await f.save();
  assert.deepEqual(f.posts.at(-1), { path: '/admin/assets/endpoints', body: { id: 'ep-db', tenant_id: 't1', alias: 'prod-db', kind: 'network', source: 'manual', address: '10.0.0.5', tags: ['prod', 'DB'] } });
  await f.button(f.row('prod-db'), 'Edit').handlers.click();
  f.field('tags').input.value = '';
  await f.save();
  assert.equal(Object.hasOwn(f.posts.at(-1).body, 'tags'), false, 'cleared tags are sent cleared');
  // A device's entry offers only its name.
  await f.button(f.row('alice-mac'), 'Rename').handlers.click();
  assert.ok(!f.nodes(f.modal().body).some((n) => n.tag === 'input' && f.field('tags') && n === f.field('tags').input && f.modal().body.includes(f.field('tags').el)));
  assert.ok(!f.modal().body.includes(f.field('tags').el));
});

// Tags are given to servers; a device carries none. A tag with steered devices or with an OS matches nothing, and is
// refused here before it is sent, and the server's refusal of it is said on the tag field (0.5.2, review R6-5).
test('a tag with steered devices or an OS is refused before it is sent, in both languages', async () => {
  for (const [lang, words] of [['en', /^Tags are a server condition/], ['ja', /^タグはサーバーの条件です。/]]) {
    for (const [other, value] of [['steered', 'steered'], ['plat', 'macos']]) {
      const f = fixture({ lang });
      await f.context.renderGroupsSection(f.section);
      await f.button(f.section, lang === 'en' ? '+ Create group' : '+ グループを作成').handlers.click();
      f.field('alias').input.value = 'x';
      f.field('tag').input.value = ' prod ';
      f.field(other).input.value = value;
      await f.save();
      assert.deepEqual(f.posts, [], 'a tag with ' + other + ': nothing was sent');
      assert.match(f.field('tag').error, words);
      assert.equal(f.modal().closed, false);
    }
  }
});

test('a tag alone, with not steered, or with a range, and an OS with steered, are saved', async () => {
  for (const [set, dynamic] of [
    [{ tag: 'prod' }, { tag: 'prod' }],
    [{ tag: 'prod', steered: 'not_steered' }, { steered: false, tag: 'prod' }],
    [{ tag: 'prod', subnet: '10.0.0.0/24' }, { subnet: '10.0.0.0/24', tag: 'prod' }],
    [{ plat: 'windows', steered: 'steered' }, { steered: true, platform: 'windows' }],
  ]) {
    const f = fixture();
    await f.context.renderGroupsSection(f.section);
    await f.button(f.section, '+ Create group').handlers.click();
    f.field('alias').input.value = 'x';
    for (const [name, value] of Object.entries(set)) f.field(name).input.value = value;
    await f.save();
    assert.deepEqual(f.posts.at(-1).body.dynamic, dynamic);
    assert.equal(f.field('tag').error, '');
  }
});

test('the server\'s refusal of a tag with a device condition is said on the tag field, and an older group is listed as it is', async () => {
  const older = { id: 'grp-old', tenant_id: 't1', alias: 'Old mix', dynamic: { steered: true, tag: 'prod' } };
  for (const [lang, words] of [['en', /^Tags are a server condition/], ['ja', /^タグはサーバーの条件です。/]]) {
    const f = fixture({ groups: [nightly, older], lang });
    f.server.refuse = 'tags are a server condition: the server sentence'; f.server.code = 'tag_with_device_condition';
    await f.context.renderGroupsSection(f.section);
    assert.ok(f.row('Old mix'), 'a group saved before is still listed');
    await f.button(f.row('Prod servers'), lang === 'en' ? 'Edit' : '編集').handlers.click();
    await f.save();
    assert.match(f.field('tag').error, words);
    assert.equal(f.field('steered').error, '');
    assert.equal(f.field('subnet').error, '');
    assert.equal(f.modal().closed, false);
    assert.deepEqual(f.store['/admin/assets/groups'].find((g) => g.id === 'grp-old'), older, 'the older group is not rewritten');
  }
});
