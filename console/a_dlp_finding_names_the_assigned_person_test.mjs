import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';
// The page-by-page read of the People directory is app.js's own.
const appSource = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
const readPeople = appSource.slice(appSource.indexOf('async function readPeopleDirectory('), appSource.indexOf('// tenantOverride names the organization'));


// DLP Findings names the person assigned to a steered device's OS account, as AI service usage does (2026-12-14),
// with the OS account beneath; without an assigned person the user column is as it was.
const source = readFileSync(new URL('./dlpfindings.js', import.meta.url), 'utf8');
const pick = (start) => { const i = source.indexOf(start); return source.slice(i, source.indexOf('\n}\n', i) + 3); };
const el = (tag, props = {}, children = []) => ({ tag, props, children: Array.isArray(children) ? children : [children] });
const text = (n) => n == null ? '' : typeof n === 'string' ? n : [n.props?.text || '', ...(n.children || []).map(text)].join(' ').trim();

function cell(finding, dir) {
  const ctx = vm.createContext({ el, bl: (x) => x.en });
  vm.runInContext(pick('function dlpUserCell(f, dir)'), ctx);
  ctx.f = finding; ctx.dir = dir;
  return vm.runInContext('dlpUserCell(f, dir)', ctx);
}

test('the assigned person by directory name and department, the OS account beneath', () => {
  const dir = new Map([['alice-subject', { name: 'Alice Example', dept: 'Engineering' }]]);
  const shown = text(cell({ person: 'alice-subject', user_id: 'WIN-1-alice' }, dir));
  assert.match(shown, /Alice Example/);
  assert.match(shown, /Engineering/);
  assert.match(shown, /WIN-1-alice/);
});

test('a person the directory does not list keeps the recorded ID', () => {
  const shown = text(cell({ person: 'alice-subject', user_id: 'WIN-1-alice' }, new Map()));
  assert.match(shown, /alice-subject/);
  assert.match(shown, /WIN-1-alice/);
});

test('without an assigned person the column is as before, including the unverified hint', () => {
  assert.equal(text(cell({ user_id: 'WIN-1-alice' }, new Map())), 'WIN-1-alice');
  assert.match(text(cell({ account: 'someone@example.com' }, new Map())), /someone@example.com \(unverified hint\)/);
});

test('the directory is read only for findings that name a person, from the control plane', () => {
  assert.match(source, /people = body\.findings\.some\(\(f\) => f\.person\) \? await dlpPeopleDirectory\(tenant\)/);
  assert.match(source, /await readPeopleDirectory\(\)/);
  assert.match(source, /dlpUserCell\(f, people\)/);
});

// Two sources may list one subject for two people (0.5.2): a finding that records the person's source is named by
// that source's person, never by the other one's.
test('a finding with the person\'s source names that source\'s person, with the source', () => {
  const dir = new Map([
    ['corp\x1fkim', { name: 'Kim Corporate', dept: 'Engineering' }],
    ['partner\x1fkim', { name: 'Kim Partner', dept: 'Sales' }],
    ['kim', { name: 'Kim Partner', dept: 'Sales' }],
  ]);
  const shown = text(cell({ person: 'kim', person_source: 'corp', user_id: 'WIN-1-kim' }, dir));
  assert.match(shown, /Kim Corporate \(corp\)/);
  assert.doesNotMatch(shown, /Kim Partner/);
  const unlisted = text(cell({ person: 'kim', person_source: 'other', user_id: 'WIN-1-kim' }, dir));
  assert.match(unlisted, /kim \(other\)/);
  assert.doesNotMatch(unlisted, /Kim Partner/);
});
