// Built-in catalog groups and bypass entries were shown by their catalog keys ("m365_auth", "slack_media",
// "apple_push"), their categories by key and their notes in English, and a rule Inspection Settings made was named
// "Bypass: slack_media" (0.5.2 walk, 2026-12-11, F11/F22/F23). They are named in the reader's words everywhere.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const read = (f) => readFileSync(new URL('./' + f, import.meta.url), 'utf8');
const inspection = read('effective_policy.js');

function catalogGo() {
  const groups = [...read('../inspectionposture/inspectionposture.go').matchAll(/Name: "([a-z0-9_]+)", Category/g)].map((m) => m[1]);
  const entries = [...read('../knownbypass/knownbypass.go').matchAll(/ID:\s*"([a-z0-9_]+)"/g)].map((m) => m[1]);
  return { groups, entries };
}

test('every built-in group and bypass entry the server ships has a name, and no screen shows the key', () => {
  const ja = vm.createContext({ bl: (x) => x.ja, escapeHtml: (s) => String(s) });
  vm.runInContext(inspection, ja);
  vm.runInContext(read('predefined_catalog.js'), ja);
  const { groups, entries } = catalogGo();
  assert.ok(groups.length >= 30 && entries.length >= 15, 'the catalog lists were not found');
  for (const g of groups) assert.notEqual(ja.catalogGroupLabel(g), g, 'group ' + g + ' has no name');
  for (const id of entries) assert.notEqual(ja.catalogEntryName({ id, name: id }), id, 'entry ' + id + ' has no name');
  assert.equal(ja.catalogGroupLabel('slack_media'), 'Slack のファイル');
  assert.equal(ja.catalogGroupLabel('a_group_of_my_own'), 'a_group_of_my_own');
  assert.equal(ja.catalogCategoryLabel('software_update'), 'ソフトウェアの更新');
  assert.equal(ja.catalogSourceLabel('builtin'), '組み込み');
  assert.equal(ja.catalogEntryWhat({ id: 'from_a_feed', description: 'kept as the update says' }), 'kept as the update says');
});

test('the rules made and shown for a catalog group use its name', () => {
  // Stored by its key and named when shown, so each reader sees it in their own language (reader of 12-11).
  assert.match(inspection, /name:"Bypass: "\+g\.name,/);
  const ja = vm.createContext({ bl: (x) => x.ja, httpErr: () => '' });
  vm.runInContext(inspection, ja);
  vm.runInContext(read('rules.js'), ja);
  assert.equal(ja.ruleDisplayName('Bypass: slack_media'), '傍受しない：Slack のファイル');
  assert.equal(ja.ruleDisplayName('Bypass: something_unknown'), 'Bypass: something_unknown');
  assert.equal(ja.ruleFlowText({ source_text: 'Any', destination_text: 'slack_media', service_text: 'Any' }), 'すべて → Slack のファイル：すべて');
  const rules = read('rules.js');
  assert.match(rules, /label: g\.built_in \? ruleCatalogGroupLabel\(g\.alias\) : g\.alias/);
  assert.match(read('assets.js'), /catalogGroupLabel\(g\.name\) : g\.name, title: g\.name/);
  const catalog = read('predefined_catalog.js');
  assert.match(catalog, /\$\{escapeHtml\(catalogEntryName\(e\)\)\}/);
  assert.match(catalog, /\$\{escapeHtml\(catalogCategoryLabel\(e\.category\)\)\}/);
  assert.match(catalog, /\$\{escapeHtml\(catalogSourceLabel\(source\)\)\}/);
  assert.match(catalog, /\$\{escapeHtml\(catalogVendorLabel\(e\.vendor\)\)\}/);
});
