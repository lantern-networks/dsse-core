// Found 2026-12-10 on the feature walk: the rule editor's source list offered the site's connector (conn-…) as a
// device. The catalog list now says which entries are connectors; the editor and the catalog screen read that.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const rules = readFileSync(new URL('./rules.js', import.meta.url), 'utf8');
const assets = readFileSync(new URL('./assets.js', import.meta.url), 'utf8');

function grab(src, name) {
  const i = src.indexOf('function ' + name + '(');
  assert.ok(i >= 0, name + ' exists');
  const j = src.indexOf('\n}\n', i);
  return src.slice(i, j + 3);
}

function load(lang) {
  const ctx = vm.createContext({ lang });
  vm.runInContext('function bl(o){return (o && (o[lang] || o.en)) || "";}\n'
    + grab(rules, 'ruleEndpointWhat') + grab(rules, 'ruleEndpointWhatLabel') + grab(rules, 'ruleSourceSubjects')
    + '\nglobalThis.t = { ruleEndpointWhat, ruleEndpointWhatLabel, ruleSourceSubjects };', ctx);
  return ctx.t;
}

test('a connector in the catalog is called a connector, not a device', () => {
  const t = load('ja');
  const what = t.ruleEndpointWhat({ kind: 'steered_device', connector: true });
  assert.equal(what, 'connector');
  assert.equal(t.ruleEndpointWhatLabel(what), 'コネクター');
  assert.equal(t.ruleEndpointWhat({ kind: 'steered_device' }), 'device');
});

test('the source list offers devices, and a connector only where a rule already names it', () => {
  const t = load('ja');
  const subjects = [
    { id: 'laptop', kind: 'endpoint', what: t.ruleEndpointWhat({ kind: 'steered_device' }) },
    { id: 'conn', kind: 'endpoint', what: t.ruleEndpointWhat({ kind: 'steered_device', connector: true }) },
  ];
  assert.deepEqual([...t.ruleSourceSubjects(subjects, [])].map((s) => s.id), ['laptop']);
  // Kept when a saved rule names it, so editing that rule does not silently drop it.
  assert.deepEqual([...t.ruleSourceSubjects(subjects, ['conn'])].map((s) => s.id), ['laptop', 'conn']);
});

test('the catalog screen does not call a connector a device', () => {
  assert.match(assets, /ep\.connector \? bl\(\{ en: "Connector", ja: "コネクター" \}\)/);
  assert.match(assets, /const isDevice = ep\.kind === "steered_device" && !ep\.connector;/);
});
