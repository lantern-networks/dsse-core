import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, existsSync} from 'node:fs';
import vm from 'node:vm';

// Every navigation entry has a "?" that opens its own help page, at the tag of the release the Console was built
// from; a Console with no release stamped opens the main branch.
const app = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
const links = readFileSync(new URL('./help_links.js', import.meta.url), 'utf8');
const load = release => {
  const context = vm.createContext({window: {DSSE_RELEASE: release}});
  vm.runInContext(links + '\nthis.HELP_PAGES = HELP_PAGES; this.helpURL = helpURL;', context);
  return context;
};

test('every navigation entry has a help page, and every page exists', () => {
  const ids = [...app.matchAll(/^\s*(?:\{ *plane: "control",\s*)?id: "([a-z-]+)"/gm)].map(m => m[1]);
  const {HELP_PAGES} = load('');
  assert.ok(ids.length >= 37);
  for (const id of ids) {
    assert.ok(HELP_PAGES[id], `no help page for ${id}`);
    assert.ok(existsSync(new URL('../docs/help/' + HELP_PAGES[id] + '.md', import.meta.url)), `missing docs/help/${HELP_PAGES[id]}.md`);
  }
  assert.deepEqual(Object.keys(HELP_PAGES).sort(), [...new Set(ids)].sort(), 'no page for an entry that is not in the navigation');
});

test('the link opens the page of this release on the company site, or the latest when no release is stamped', () => {
  assert.equal(load('0.5.2').helpURL('egress-rules'), 'https://lantern-networks.co.jp/help/0.5.2/internet-access/');
  assert.equal(load('').helpURL('egress-rules'), 'https://lantern-networks.co.jp/help/internet-access/');
  assert.equal(load('not-a-version').helpURL('idp'), 'https://lantern-networks.co.jp/help/idp-integration/');
  assert.equal(load('0.5.2').helpURL('no-such-screen'), '');
});

test('the "?" is put beside the title once, and every screen gets it', () => {
  const made = [];
  const title = {children: [], querySelector: () => title.children.find(c => c['data-help-link']) || null, appendChild(c) { this.children.push(c); }};
  const content = {querySelector: () => title};
  const context = vm.createContext({window: {DSSE_RELEASE: '0.5.2'}, bl: v => v.ja, document: {createTextNode: t => ({t})},
    el: (tag, attrs) => { const n = {tag, ...attrs}; made.push(n); return n; }});
  vm.runInContext(links, context);
  context.attachHelpLink(content, 'idp');
  context.attachHelpLink(content, 'idp');
  const link = title.children.filter(c => c['data-help-link']);
  assert.equal(link.length, 1);
  assert.equal(link[0].href, 'https://lantern-networks.co.jp/help/0.5.2/idp-integration/');
  assert.equal(link[0].target, '_blank');
  assert.match(link[0].title, /ヘルプ/);
  assert.match(app, /function renderGroup\(groupId\) \{\n  renderGroupView\(groupId\);[\s\S]{0,200}attachHelpLink\(document\.getElementById\("content"\), group\.id\)/);
  const html = readFileSync(new URL('./console.html', import.meta.url), 'utf8');
  assert.ok(html.indexOf('release.js') < html.indexOf('help_links.js') && html.indexOf('help_links.js') < html.indexOf('src="app.js"'));
});

test('the image stamps the release from VERSION', () => {
  const docker = readFileSync(new URL('../deploy/Dockerfile.console', import.meta.url), 'utf8');
  assert.match(docker, /window\.DSSE_RELEASE = .*< VERSION\)" > console\/release\.js/);
});

// The help is part of the screens and is published in both languages (12-14): a Japanese screen opens the
// Japanese page of the same release, and switching the language re-points every "?" already drawn.
test('a Japanese screen opens the Japanese page, and every page exists in Japanese', () => {
  const {HELP_PAGES, helpURL} = load('0.5.2');
  for (const page of Object.values(HELP_PAGES)) {
    assert.ok(existsSync(new URL('../docs/help/ja/' + page + '.md', import.meta.url)), `missing docs/help/ja/${page}.md`);
  }
  assert.equal(helpURL('egress-rules', 'ja'), 'https://lantern-networks.co.jp/ja/help/0.5.2/internet-access/');
  assert.equal(helpURL('egress-rules', 'en'), 'https://lantern-networks.co.jp/help/0.5.2/internet-access/');
  const context = vm.createContext({window: {DSSE_RELEASE: '0.5.2'}, lang: 'ja'});
  vm.runInContext(links + '\nthis.helpURL = helpURL;', context);
  assert.equal(context.helpURL('idp'), 'https://lantern-networks.co.jp/ja/help/0.5.2/idp-integration/');
});

test('switching the language re-points the "?" already on the screen', () => {
  const attrs = {'data-help-group': 'idp', href: 'old'};
  const a = {getAttribute: k => attrs[k], setAttribute: (k, v) => { attrs[k] = v; }};
  const context = vm.createContext({window: {DSSE_RELEASE: '0.5.2'}, lang: 'en', bl: v => v[context.lang] || v.en,
    document: {querySelectorAll: () => [a]}});
  vm.runInContext(links, context);
  context.lang = 'ja';
  context.refreshHelpLinks();
  assert.equal(attrs.href, 'https://lantern-networks.co.jp/ja/help/0.5.2/idp-integration/');
  assert.equal(attrs.title, 'この画面のヘルプ');
  assert.match(app, /function setLang\(l\) \{[^\n]*refreshHelpLinks\(\)/);
});

// 0.5.3: a screen that drew its title again, on reload or on choosing a tab, lost its "?".
test('a title drawn again gets its "?" again, and an older screen stops being watched', () => {
  const makeTitle = () => ({children: [], querySelector() { return this.children.find(c => c['data-help-link']) || null; }, appendChild(c) { this.children.push(c); }});
  let title = makeTitle();
  const content = {querySelector: () => title}, watchers = [];
  const context = vm.createContext({window: {}, bl: v => v.en, document: {createTextNode: t => ({t})}, el: (tag, attrs) => ({tag, ...attrs}),
    MutationObserver: class { constructor(f) { this.f = f; watchers.push(this); } observe(node, o) { this.on = node === content && o.childList && o.subtree; } disconnect() { this.on = false; } }});
  vm.runInContext(links, context);
  context.attachHelpLink(content, 'idp');
  title = makeTitle(); watchers[0].f(); watchers[0].f();
  assert.equal(title.children.filter(c => c['data-help-link']).length, 1);
  context.attachHelpLink(content, 'egress-rules');
  assert.deepEqual(watchers.map(w => !!w.on), [false, true]);
});
