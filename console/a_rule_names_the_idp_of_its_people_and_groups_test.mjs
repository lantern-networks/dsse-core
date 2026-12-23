// A rule's people and IdP groups say which IdP they come from (0.5.2). A person was followed by the raw source id
// (the IdP connection's id), and an IdP group by nothing, so a rule whose group two IdPs fill read like one IdP's.
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';
// The page-by-page read of the People directory is app.js's own.
const appSource = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
const readPeople = appSource.slice(appSource.indexOf('async function readPeopleDirectory('), appSource.indexOf('// tenantOverride names the organization'));


const load = (lang = 'en', answers = {}) => {
  const calls = [];
  const c = vm.createContext({
    bl: (b) => b[lang],
    el: () => ({}),
    apiFetch: async (...args) => { calls.push(args); const a = answers[args[1]]; if (a instanceof Error) throw a; return a || {ok: false, status: 503}; },
  });
  vm.runInContext(readPeople, c);
  vm.runInContext(readFileSync(new URL('./rules.js', import.meta.url), 'utf8'), c);
  return {c, calls};
};
const directory = {ok: true, body: {identities: [
  {subject: 'kim', source: 'idp-a', display_name: 'Kim Example', department: 'Eng'},
  {subject: 'kim', source: 'idp-b', display_name: 'Kim Partner', department: 'Eng'},
  {subject: 'lee', source: 'manual', display_name: 'Lee', department: 'Sales'},
  {subject: 'old', source: 'idp-c', display_name: 'Old', department: 'Legal', status: 'deleted'},
  {subject: 'csv', source: 'hr-file', display_name: 'Csv', department: 'Ops'},
]}};
const connections = {ok: true, body: {connections: [{idp_id: 'idp-a', display_name: 'Corporate sign-in'}, {idp_id: 'idp-b', display_name: 'Partner SSO'}, {idp_id: 'idp-c', display_name: ''}]}};

test('a person is followed by the IdP they come from, by its name', async () => {
  const {c, calls} = load('en', {'/admin/human-identities?limit=1000': directory, '/admin/idp-connections': connections});
  const [people, idps] = await Promise.all([c.rulePeopleDirectory(), c.ruleIdpNames()]);
  const idpCall = calls.find((x) => x[1] === '/admin/idp-connections');
  assert.equal(idpCall[0], 'GET');
  assert.equal(idpCall[3], 'control');
  const idx = {aliasByID: {}, people, idps};
  assert.equal(c.names(['iduser:kim'], idx, [{source: 'idp-a', subject: 'kim'}, {source: 'idp-b', subject: 'kim'}]), 'Kim Example (Corporate sign-in), Kim Partner (Partner SSO)');
  assert.equal(c.names(['iduser:lee'], idx, [{source: 'manual', subject: 'lee'}]), 'Lee (Added by hand)');
  assert.equal(c.names(['iduser:csv'], idx, [{source: 'hr-file', subject: 'csv'}]), 'Csv (hr-file)', 'a source that is no IdP is named as the People screen names it');
  assert.equal(c.names(['iduser:old'], idx, []), 'old (source not recorded)');
});

test('an IdP group is followed by the IdPs whose people are in it', async () => {
  const {c} = load('en', {'/admin/human-identities?limit=1000': directory, '/admin/idp-connections': connections});
  const idx = {aliasByID: {}, people: await c.rulePeopleDirectory(), idps: await c.ruleIdpNames()};
  assert.equal(c.names(['idgroup:Eng'], idx), 'Eng (Corporate sign-in, Partner SSO)');
  assert.equal(c.names(['idgroup:Sales'], idx), 'Sales (Added by hand)');
  assert.equal(c.names(['idgroup:Legal'], idx), 'Legal', 'people taken off the list fill no group');
  assert.equal(c.names(['idgroup:Nobody'], idx), 'Nobody');
  const rule = {source: ['idgroup:Eng', 'iduser:kim'], people: [{source: 'idp-a', subject: 'kim'}], destination: ['*'], service_id: ''};
  assert.match(c.ruleExpr(rule, idx), /^Eng \(Corporate sign-in, Partner SSO\), Kim Example \(Corporate sign-in\) → /);
});

test('in Japanese the IdPs are in full-width parentheses, separated by 、', async () => {
  const {c} = load('ja', {'/admin/human-identities?limit=1000': directory, '/admin/idp-connections': connections});
  const idx = {aliasByID: {}, people: await c.rulePeopleDirectory(), idps: await c.ruleIdpNames()};
  assert.equal(c.names(['idgroup:Eng'], idx), 'Eng（Corporate sign-in、Partner SSO）');
  assert.equal(c.names(['iduser:kim'], idx, [{source: 'idp-a', subject: 'kim'}]), 'Kim Example（Corporate sign-in）');
});

test('IdP names that cannot be read leave the source as it is, and a group named alone', async () => {
  for (const answer of [{ok: false, status: 403}, new Error('offline'), {ok: true, body: {}}]) {
    const {c} = load('en', {'/admin/human-identities?limit=1000': directory, '/admin/idp-connections': answer});
    const idx = {aliasByID: {}, people: await c.rulePeopleDirectory(), idps: await c.ruleIdpNames()};
    assert.equal(c.names(['iduser:kim'], idx, [{source: 'idp-a', subject: 'kim'}]), 'Kim Example (idp-a)');
    assert.equal(c.names(['idgroup:Eng'], idx), 'Eng (idp-a, idp-b)');
  }
  const {c} = load('en', {'/admin/human-identities?limit=1000': {ok: false, status: 503}});
  const idx = {aliasByID: {}, people: await c.rulePeopleDirectory(), idps: await c.ruleIdpNames()};
  assert.equal(c.names(['idgroup:Eng'], idx), 'Eng');
  assert.equal(c.names(['idgroup:Eng'], {aliasByID: {}}), 'Eng', 'a list that read no directory names the group alone');
});

test('the Source picker names a repeated person by their IdP, and both lists read the IdP names', () => {
  const {c} = load();
  const idps = new Map([['idp-a', 'Corporate sign-in'], ['idp-b', 'Partner SSO']]);
  const tree = c.identityTreeFromDirectory(directory.body.identities, idps);
  const eng = tree.find((g) => g.group === 'Eng');
  assert.deepEqual([...eng.people].map((p) => p.label), ['Kim Example (Corporate sign-in)', 'Kim Partner (Partner SSO)']);
  const src = readFileSync(new URL('./rules.js', import.meta.url), 'utf8');
  assert.equal((src.match(/\)\) \[idx\.people, idx\.idps\] = await Promise\.all\(\[rulePeopleDirectory\(\), ruleIdpNames\(\)\]\);/g) || []).length, 2,
    'the Internet Access and the Connector Access lists both read the IdP names');
  assert.match(src, /src\.setIdpTree\(identityTreeFromDirectory\(items, idps\)\)/);
});
