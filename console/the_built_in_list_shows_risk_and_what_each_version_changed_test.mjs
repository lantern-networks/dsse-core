// The Built-in Bypass List shows each entry's risk (the risk of not inspecting it) in the reader's words, and, for
// every signed update in the history, what it changed from the version before it — or, for the first update, from
// the list this release ships, which the feed status now carries (0.5.2).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('./predefined_catalog.js', import.meta.url), 'utf8');

function node(tag, props = {}, children = []) {
  const n = { tag, ...props, style: {}, children: [], listeners: {},
    appendChild(c) { if (c != null) this.children.push(c); return c; },
    addEventListener(k, f) { this.listeners[k] = f; } };
  for (const c of [children].flat(Infinity)) if (c != null && c !== '') n.children.push(c);
  return n;
}
const all = (n) => [n, ...(n.children || []).filter((c) => typeof c === 'object').flatMap(all)];
const text = (n) => all(n).map((x) => x.text || '').join(' ');

function load(lang) {
  const modals = [];
  const c = vm.createContext({ bl: (x) => x[lang] || x.en, escapeHtml: (s) => String(s), uiWhen: (s) => s, el: node,
    uiModal: (spec) => { const m = { spec, close() {} }; modals.push(m); return m; }, answeringForTheDeployment: () => false,
    idpSession: { permissions: ['admin.policy.write'] } });
  vm.runInContext(source, c);
  return { c, modals };
}
// A container whose innerHTML is kept as a string, and whose buttons are those the string names.
function host() {
  const h = { innerHTML: '', buttons: {} };
  h.querySelector = () => null;
  h.querySelectorAll = (sel) => {
    const attr = (sel.match(/\[data-([\w-]+)\]/) || [])[1];
    if (!attr) return [];
    return [...h.innerHTML.matchAll(new RegExp('data-' + attr + '="([^"]*)"', 'g'))].map((m) => {
      const b = { dataset: { [attr.replace(/-(\w)/g, (_, x) => x.toUpperCase())]: m[1] }, addEventListener(k, f) { b.click = f; } };
      (h.buttons[attr] = h.buttons[attr] || []).push(b);
      return b;
    });
  };
  return h;
}

const apns = { id: 'apple_push', name: 'APNs', vendor: 'Apple', category: 'push', risk: 'low', patterns: ['*.push.apple.com'] };
const update = { id: 'windows_update', name: 'Windows Update', vendor: 'Microsoft', category: 'software_update', risk: 'medium', patterns: ['*.windowsupdate.com'] };
const fido = { id: 'fido2_passkey_hybrid_cable', name: 'caBLE', vendor: 'FIDO', category: 'authentication', risk: 'high', patterns: ['cable.ua5v.com'] };

test('every entry shows its risk of not being inspected, in the reader\'s words', () => {
  for (const [lang, words, head] of [['ja', ['低', '中', '高'], 'リスク'], ['en', ['Low', 'Medium', 'High'], 'Risk']]) {
    const { c } = load(lang);
    const h = host();
    c.paintCatalog(h, null, { version: 7, entries: [apns, update, fido], overrides: [] }, false);
    assert.match(h.innerHTML, new RegExp('<th title="[^"]+">' + head + '</th>'));
    assert.match(h.innerHTML, /<col class="c-risk">/);
    for (const w of words) assert.match(h.innerHTML, new RegExp('>' + w + '</span></td>'));
    assert.doesNotMatch(h.innerHTML, />(low|medium|high)</, 'not the stored value');
  }
  const { c } = load('ja');
  assert.equal(c.catalogRiskLabel('extreme'), 'extreme', 'a value an update adds is shown as it came');
  assert.equal(c.catalogRiskLabel(''), '—');
});

test('a version is compared with the one before it: entries added, removed, and host names or risk changed', () => {
  const { c } = load('ja');
  const before = [apns, update];
  const after = [{ ...apns, patterns: ['*.push.apple.com', 'api.push.apple.com'] }, fido, { ...update, risk: 'high', patterns: [] }];
  const d = c.catalogDiff(before, after);
  assert.deepEqual(JSON.parse(JSON.stringify(d.added.map((e) => e.id))), ['fido2_passkey_hybrid_cable']);
  assert.equal(d.removed.length, 0);
  assert.deepEqual(JSON.parse(JSON.stringify(d.changed.map((x) => [x.entry.id, x.added, x.removed, x.risk]))),
    [['apple_push', ['api.push.apple.com'], [], null], ['windows_update', [], ['*.windowsupdate.com'], { from: 'medium', to: 'high' }]]);
  assert.equal(c.catalogDiffSummary(d), '追加1件、変更2件');
  assert.equal(c.catalogDiffSummary(c.catalogDiff([apns, update], [apns])), '削除1件');
  assert.equal(c.catalogDiffSummary(c.catalogDiff([apns], [apns])), '違いなし');
});

test('the history says what each update changed, the first one against the built-in list', () => {
  const { c, modals } = load('ja');
  const applied = (v, entries) => ({ catalog_version: v, entries, signing_key_id: 'k', applied_at: '2026-12-01T00:00:00Z' });
  const v8 = applied(8, [apns, update, fido]), v9 = applied(9, [apns, fido]);
  const st = { source: 'feed', catalog_version: 9, stale: false, current: v9, history: [v8, v9], builtin: { version: 7, entries: [apns, update] } };
  const h = host();
  c.paintCatalogFeed(h, st);
  assert.match(h.innerHTML, /<th>前のバージョンとの違い<\/th>/);
  assert.match(h.innerHTML, /<td>v9<\/td>.*?<td>削除1件 <button data-diff="9">違いを見る<\/button><\/td>/s);
  assert.match(h.innerHTML, /<td>v8<\/td>.*?<td>追加1件 <button data-diff="8">違いを見る<\/button><\/td>/s);
  h.buttons.diff.find((b) => b.dataset.diff === '8').click();
  const first = modals.at(-1).spec;
  assert.equal(first.title, 'v8 の変更点');
  assert.match(text({ children: first.body }), /組み込みの一覧（v7）と比べた違いです。/);
  assert.match(text({ children: first.body }), /追加した項目.*端末をまたぐパスキー（FIDO2 ハイブリッド方式）.*cable\.ua5v\.com/s);
  h.buttons.diff.find((b) => b.dataset.diff === '9').click();
  const second = modals.at(-1).spec;
  assert.match(text({ children: second.body }), /v8 と比べた違いです。/);
  assert.match(text({ children: second.body }), /削除した項目.*Windows Update と配信の最適化/s);
});

test('with nothing older to compare with, the history says a dash and offers no button', () => {
  const { c } = load('en');
  const v8 = { catalog_version: 8, entries: [apns], signing_key_id: 'k', applied_at: '2026-12-01T00:00:00Z' };
  for (const builtin of [undefined, { version: 8, entries: [apns] }, { version: 9, entries: [apns] }]) {
    const h = host();
    c.paintCatalogFeed(h, { source: 'feed', catalog_version: 8, stale: false, current: v8, history: [v8], builtin });
    assert.doesNotMatch(h.innerHTML, /data-diff/);
    assert.match(h.innerHTML, /<td><span class="group-desc">—<\/span><\/td>/);
  }
});
