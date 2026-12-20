// Found 2026-12-10 on the feature walk: a site created a moment ago, with no connector yet, was badged "cannot be confirmed"
// beside "0 of 0 connectors online" — it read as a fault on a site that had nothing wrong with it.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const src = readFileSync(new URL('./sites.js', import.meta.url), 'utf8');

function grab(name) {
  const i = src.indexOf('function ' + name + '(');
  assert.ok(i >= 0, name + ' exists');
  const j = src.indexOf('\n}\n', i);
  return src.slice(i, j + 3);
}

function load(lang) {
  const ctx = vm.createContext({ lang });
  vm.runInContext('function bl(o){return (o && (o[lang] || o.en)) || "";}\nfunction uiBadge(text, kind){return {text, kind};}\n'
    + grab('siteHealthBadge') + grab('siteStateBadge') + '\nglobalThis.t = { siteStateBadge };', ctx);
  return ctx.t;
}

test('a site with no connector says so, not that its state is unknown', () => {
  const t = load('ja');
  const badge = t.siteStateBadge('unknown', 0);
  assert.equal(badge.text, 'コネクターなし');
  assert.equal(badge.kind, 'off');
});

test('a site with connectors still shows its health', () => {
  const t = load('ja');
  assert.equal(t.siteStateBadge('healthy', 2).text, '正常');
  assert.equal(t.siteStateBadge('down', 1).text, '停止');
});

test('the site card uses the badge and drops "0 of 0 online"', () => {
  assert.match(src, /opts\.orphan \? null : siteStateBadge\(s\.health, total\)/);
  assert.match(src, /total > 0 \? el\("span", \{ class: "ui-view-desc", text: bl\(\{ en: online \+ " \/ " \+ total \+ " connectors online"/);
});
