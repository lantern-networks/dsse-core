// Review R3-2 (2026-12-18). Two identity providers of one organization can each list a subject for a different
// person; picked by subject alone, an allow for one admitted the other. The editor now picks a person with the
// source that lists them and the rule records both.
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

const make = (tag, attrs = {}, children = []) => {
  const node = {tag, className: attrs.class || '', style: {}, children: [], value: attrs.value || '', checked: false,
    textContent: attrs.text || '', events: {}, classList: {add() {}, toggle() {}},
    appendChild(child) { this.children.push(child); return child; },
    addEventListener(name, fn) { this.events[name] = fn; }};
  for (const child of (Array.isArray(children) ? children : [children])) if (child) node.appendChild(child);
  return node;
};
const load = () => {
  const c = vm.createContext({bl: b => b.en, el: make, uiBadge: label => make('span', {text: label})});
  vm.runInContext(readFileSync(new URL('./rules.js', import.meta.url), 'utf8'), c);
  return c;
};
const texts = n => [n.textContent, ...n.children.flatMap(texts)].filter(Boolean);
const people = (picker) => {
  const out = [];
  const walk = (n) => { if (n.className.includes('subject-idp-person')) out.push(n); n.children.forEach(walk); };
  walk(picker.el);
  return out;
};

test('the directory tree keeps each source\'s person apart and says which source where a subject repeats', () => {
  const tree = load().identityTreeFromDirectory([
    {department: 'Sales', subject: 'kim', display_name: 'Kim', source: 'corp'},
    {department: 'HR', subject: 'kim', display_name: 'Kim', source: 'partner'},
    {department: 'HR', subject: 'lee', display_name: 'Lee', source: 'manual'},
    {department: 'HR', subject: 'gone', display_name: 'Gone', source: 'corp', status: 'deleted'},
  ]);
  assert.deepEqual(JSON.parse(JSON.stringify(tree)), [
    {group: 'HR', people: [{id: 'kim', source: 'partner', label: 'Kim (partner)'}, {id: 'lee', source: 'manual', label: 'Lee'}]},
    {group: 'Sales', people: [{id: 'kim', source: 'corp', label: 'Kim (corp)'}]},
  ]);
});

test('a person picked from the tree is saved with their source', () => {
  const c = load();
  const picker = c.subjectPicker('Source', [], {identityGroups: true, idpTree: [
    {group: 'Sales', people: [{id: 'kim', source: 'corp', label: 'Kim (corp)'}]},
    {group: 'HR', people: [{id: 'kim', source: 'partner', label: 'Kim (partner)'}]},
  ]});
  const rows = people(picker);
  assert.equal(rows.length, 2, 'the two kims are two people');
  rows[0].children[0].checked = true;
  const {source, people: named} = c.ruleSourceAndPeople(picker.selected());
  assert.deepEqual(JSON.parse(JSON.stringify(source)), ['iduser:kim']);
  assert.deepEqual(JSON.parse(JSON.stringify(named)), [{source: 'corp', subject: 'kim'}]);
  // Both kims: one source entry, two people.
  rows[1].children[0].checked = true;
  const both = c.ruleSourceAndPeople(picker.selected());
  assert.deepEqual(JSON.parse(JSON.stringify(both.source)), ['iduser:kim']);
  assert.equal(both.people.length, 2);
});

test('editing a rule checks the person it names with their source, and marks a subject named alone', () => {
  const c = load();
  const picker = c.subjectPicker('Source', [], {identityGroups: true});
  picker.setSelected(['iduser:kim', 'iduser:old', 'idgroup:Eng'], [{source: 'partner', subject: 'kim'}]);
  const {source, people: named} = c.ruleSourceAndPeople(picker.selected());
  assert.deepEqual(JSON.parse(JSON.stringify(named)), [{source: 'partner', subject: 'kim'}]);
  assert.deepEqual([...source].sort(), ['idgroup:Eng', 'iduser:kim', 'iduser:old']);
  assert.ok(texts(picker.el).some(t => t === 'old (source not recorded)'), 'a subject named alone says its source was not recorded');
  // When the tree arrives, the partner kim is not offered a second time.
  picker.setIdpTree([{group: 'HR', people: [{id: 'kim', source: 'partner', label: 'Kim（partner）'}, {id: 'kim', source: 'corp', label: 'Kim（corp）'}]}]);
  assert.equal(people(picker).length, 1, 'only the corp kim is added from the tree');
  assert.ok(texts(picker.el).includes('Kim（partner）'), 'the prefilled kim takes the name the tree gives them');
});

test('the save is confirmed only when the server keeps the people', () => {
  const c = load();
  const expected = {id: 'r1', plane: 'egress', priority: 1, name: 'n', source: ['iduser:kim'], people: [{source: 'corp', subject: 'kim'}], destination: ['*'], action: {access: 'allow', inspection: 'inspect'}};
  const saved = {...expected, tenant_id: 't', status: 'active', stage: 'enforce'};
  c.validateRuleSave({ok: true, status: 200, body: saved}, expected, 't');
  for (const body of [{...saved, people: []}, {...saved, people: [{source: 'partner', subject: 'kim'}]}, {...saved, people: undefined}]) {
    assert.throws(() => c.validateRuleSave({ok: true, status: 200, body}, expected, 't'));
  }
});
