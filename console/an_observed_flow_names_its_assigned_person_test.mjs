// Parked item A1 (0.5.2). The Observations list's User column showed the OS account that made a flow, not the person
// an administrator assigned to it, who is the one the rules naming people judge. It now names the person, by the
// People directory's name with their source, and the OS account beneath.
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

const el = (tag, props = {}, children = []) => ({tag, props, children: Array.isArray(children) ? children : [children]});
const text = (n) => n == null ? '' : typeof n === 'string' ? n : [n.props?.text || '', ...(n.children || []).map(text)].join(' ').replace(/\s+/g, ' ').trim();

function load(lang = 'en', apiFetch = async () => ({ok: false, status: 503})) {
  const calls = [];
  const c = vm.createContext({
    bl: (b) => b[lang], el, uiBadge: (label) => el('span', {text: label}),
    document: {createTextNode: (t) => t},
    apiFetch: async (...args) => { calls.push(args); return apiFetch(...args); },
  });
  vm.runInContext(readFileSync(new URL('./rules.js', import.meta.url), 'utf8'), c);
  vm.runInContext(readFileSync(new URL('./eastwestadvanced.js', import.meta.url), 'utf8'), c);
  return {c, calls};
}

test('a flow from a device assigned to a person names the person with their source, the OS account beneath', () => {
  const {c} = load();
  const cell = c.ewObservedUserCell({person_subject: 'kim', person_source: 'corp', user: 'WIN-1\\kim'}, new Map([['corp\u0000kim', 'Kim Example']]));
  assert.equal(text(cell), 'Kim Example (corp) WIN-1\\kim');
  assert.equal(cell.children[0].props.text, 'Kim Example (corp)', 'the person is the primary line');
  assert.equal(cell.children[1].props.class, 'ui-view-desc', 'the OS account sits beneath');
});

test('a person the directory does not name keeps their subject; in Japanese the source is in full-width parentheses', () => {
  assert.equal(text(load().c.ewObservedUserCell({person_subject: 'kim', person_source: 'corp', user: 'kim'}, new Map())), 'kim (corp) kim');
  assert.equal(text(load('ja').c.ewObservedUserCell({person_subject: 'lee', person_source: 'manual'}, new Map([['manual\u0000lee', 'Lee']]))), 'Lee（手動で追加）');
});

test('a flow with no assigned person shows the OS account, or system traffic, as before', () => {
  const {c} = load();
  assert.equal(text(c.ewObservedUserCell({user: 'WIN-1\\kim', person_unknown: true}, new Map())), '👤 WIN-1\\kim human');
  assert.equal(text(c.ewObservedUserCell({}, new Map())), 'system');
});

test('the list reads the People directory only when a flow names a person, before it clears the view', () => {
  const src = readFileSync(new URL('./eastwestadvanced.js', import.meta.url), 'utf8');
  const body = src.slice(src.indexOf('async function ewObservations('), src.indexOf('function ewObservedUserCell('));
  const read = body.indexOf('obs.some((o) => o && o.person_subject) ? await rulePeopleDirectory() : new Map()');
  assert.ok(read > 0, 'the directory is read only for flows that name a person');
  assert.ok(read < body.indexOf('section.innerHTML = ""'), 'the directory is read before the view is cleared');
  assert.match(body, /const userCell = ewObservedUserCell\(o, people\);/);
});
