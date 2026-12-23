// Parked item A7 (0.5.2). The rule lists showed a person as the raw "iduser:<subject>", while an IdP group was shown
// by its name. A person is named as the Source picker names them: the People directory's name, with the source the
// rule records for them in parentheses; a subject a rule names without a source says so.
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';
// The page-by-page read of the People directory is app.js's own.
const appSource = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
const readPeople = appSource.slice(appSource.indexOf('async function readPeopleDirectory('), appSource.indexOf('// tenantOverride names the organization'));


const load = (lang = 'en', directory) => {
  const calls = [];
  const c = vm.createContext({
    bl: (b) => b[lang],
    el: () => ({}),
    apiFetch: async (...args) => { calls.push(args); return directory; },
  });
  vm.runInContext(readPeople, c);
  vm.runInContext(readFileSync(new URL('./rules.js', import.meta.url), 'utf8'), c);
  return {c, calls};
};
const people = new Map([['corp\u0000kim', 'Kim Example'], ['partner\u0000kim', 'Kim Partner']]);

test('a person in the rule list is named with their source, not as iduser:<subject>', () => {
  const {c} = load();
  const idx = {aliasByID: {db: 'Database'}, people};
  const rule = {source: ['iduser:kim', 'idgroup:Eng'], people: [{source: 'corp', subject: 'kim'}], destination: ['db'], service_id: ''};
  const expr = c.ruleExpr(rule, idx);
  assert.doesNotMatch(expr, /iduser:/);
  assert.match(expr, /^Kim Example \(corp\), Eng → Database/);
});

test('the same subject from two sources is named twice, each with its source', () => {
  const {c} = load();
  const shown = c.names(['iduser:kim'], {aliasByID: {}, people}, [{source: 'corp', subject: 'kim'}, {source: 'partner', subject: 'kim'}]);
  assert.equal(shown, 'Kim Example (corp), Kim Partner (partner)');
});

test('a person the directory does not name keeps their subject, and a person added by hand says so', () => {
  const {c} = load();
  assert.equal(c.names(['iduser:lee'], {aliasByID: {}}, [{source: 'idp-a', subject: 'lee'}]), 'lee (idp-a)');
  assert.equal(c.names(['iduser:lee'], {aliasByID: {}, people: new Map([['manual\u0000lee', 'Lee']])}, [{source: 'manual', subject: 'lee'}]), 'Lee (Added by hand)');
});

test('a subject a rule names without a source says its source was not recorded', () => {
  assert.equal(load().c.names(['iduser:old'], {aliasByID: {}}, []), 'old (source not recorded)');
  assert.equal(load('ja').c.names(['iduser:old'], {aliasByID: {}}, undefined), 'old（取り込み元の記録なし）');
});

test('in Japanese the source is in full-width parentheses', () => {
  const {c} = load('ja');
  assert.equal(c.names(['iduser:kim'], {aliasByID: {}, people}, [{source: 'corp', subject: 'kim'}]), 'Kim Example（corp）');
  assert.equal(c.rulePersonLabel('Lee', 'manual'), 'Lee（手動で追加）');
});

test('the directory is read from the control plane, and only for lists that name a person', async () => {
  const {c, calls} = load('en', {ok: true, body: {identities: [
    {subject: 'kim', source: 'corp', display_name: 'Kim Example'},
    {subject: 'lee', source: 'manual', email: 'lee@example.com'},
    {subject: 'nameless', source: 'corp'},
  ]}});
  const dir = await c.rulePeopleDirectory();
  assert.deepEqual(JSON.parse(JSON.stringify(calls[0].slice(0, 2))), ['GET', '/admin/human-identities?limit=1000']);
  assert.equal(calls[0][3], 'control');
  assert.deepEqual(JSON.parse(JSON.stringify([...dir.entries()])), [['corp\u0000kim', 'Kim Example'], ['manual\u0000lee', 'lee@example.com']]);
  assert.equal(c.ruleNamesIdentities([{source: ['dev-1']}]), false);
  assert.equal(c.ruleNamesIdentities([{source: ['iduser:kim']}]), true);
  assert.equal(c.ruleNamesIdentities([{source: ['idgroup:Eng']}]), true);
  const src = readFileSync(new URL('./rules.js', import.meta.url), 'utf8');
  assert.match(src, /if \(ruleNamesIdentities\(rules\)\) \[idx\.people, idx\.idps\] = await Promise\.all\(\[rulePeopleDirectory\(\), ruleIdpNames\(\)\]\);/);
  assert.match(src, /names\(r\.source, idx, r\.people\)/);
});

test('a directory that cannot be read leaves people named by their subject', async () => {
  const {c} = load('en', {ok: false, status: 503});
  const dir = await c.rulePeopleDirectory();
  assert.equal(dir.size, 0);
  assert.equal(c.names(['iduser:kim'], {aliasByID: {}, people: dir}, [{source: 'corp', subject: 'kim'}]), 'kim (corp)');
});
