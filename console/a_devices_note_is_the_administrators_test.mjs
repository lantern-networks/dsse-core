import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// Found on the help walk (2026-12-14): a customer's device row showed "enrolled with a token issued by
// admin@… (adm_…)" where the help says the memo written when the device was added appears.
const fn = (file, name) => {
  const source = readFileSync(new URL('./' + file, import.meta.url), 'utf8');
  const start = source.indexOf('function ' + name);
  return source.slice(start, source.indexOf('\n}\n', start) + 3);
};
const context = vm.createContext({});
vm.runInContext('function bl(o){return o.en;}\n' + fn('grants.js', 'enrolmentNoteText') + fn('devices.js', 'devicesNoteParts') +
  '\nglobalThis.__parts = devicesNoteParts;', context);
const parts = (note) => ({...context.__parts(note)});

test('an enrolment record is not the memo, and names the issuer without the account id', () => {
  const p = parts('enrolled with a token issued by admin@example.test (adm_3359271d66648f84ab8be5a27bb1ed8f)');
  assert.equal(p.memo, '');
  assert.equal(p.record, 'Enrolled with a token issued by admin@example.test');
  assert.doesNotMatch(p.record, /adm_/);
});

test('a record that names only an account id does not show the id', () => {
  const p = parts('enrolled with a token issued by adm_3359271d66648f84ab8be5a27bb1ed8f');
  assert.equal(p.memo, '');
  assert.equal(p.record, 'Enrolled with an enrolment token');
});

test('the plain enrolment record is a record too', () => {
  assert.deepEqual(parts('enrolled via POST /enroll'), {memo: '', record: 'Enrolled; who approved it was not recorded'});
});

test('what an administrator typed is the memo, as typed', () => {
  assert.deepEqual(parts('Finance laptop, second floor'), {memo: 'Finance laptop, second floor', record: ''});
  assert.deepEqual(parts(''), {memo: '', record: ''});
});

test('the row shows the memo and the record in different places', () => {
  const source = readFileSync(new URL('./devices.js', import.meta.url), 'utf8');
  assert.match(source, /const note = devicesNoteParts\(d\.note\);/);
  assert.match(source, /class: "dev-enrolled", text: note\.record/);
});
