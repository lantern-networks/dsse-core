// A custom identifier or an EDM dataset could only be named in lowercase ASCII, so 「社員番号」 was refused and the
// ASCII name was what the policy list and the findings showed (0.5.2 walk, 2026-12-11: fixed in 0.5.2). The
// name is accepted in any script, by the same rule as the server's dlp.identifierNameOK (same cases there).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const c = vm.createContext({ bl: (x) => x.ja });
vm.runInContext(readFileSync(new URL('./dlplibrary.js', import.meta.url), 'utf8'), c);

test('the Console accepts the names the server accepts', () => {
  for (const ok of ['employee_id', 'EmployeeID', '社員番号', 'プロジェクトコード', 'customer-record', 'a1']) assert.equal(c.dlpLibraryName(ok), true, ok);
  for (const bad of ['e', '社員 番号', '社員・番号', '1番', '番'.repeat(41), '', '_x', '・社員', '１番']) assert.equal(c.dlpLibraryName(bad), false, bad);
});

test('the forms say a name may be Japanese, and check it with the shared rule', () => {
  for (const f of ['dlpclassifiers.js', 'dlpfingerprints.js']) {
    const src = readFileSync(new URL('./' + f, import.meta.url), 'utf8');
    assert.match(src, /validate: \(v\) => dlpLibraryNameProblem\(v\)/, f);
    assert.doesNotMatch(src, /\[a-z\]\[a-z0-9_\]/, f);
  }
  assert.match(c.dlpLibraryNameHint({ en: 'x', ja: '社員番号' }), /日本語も使えます（例：社員番号）/);
});

test('the findings name built-in identifiers as the policy editor does', () => {
  const src = readFileSync(new URL('./dlpfindings.js', import.meta.url), 'utf8');
  const f = vm.createContext({ bl: (x) => x.ja, DLP_BUILTIN_IDENTIFIERS: [{ id: 'my_number', label: { en: 'My Number', ja: 'マイナンバー' } }] });
  vm.runInContext(readFileSync(new URL('./dlppolicies.js', import.meta.url), 'utf8'), f);
  vm.runInContext(src, f);
  assert.equal(f.dlpFindingIdentifierLabel('my_number'), 'マイナンバー');
  assert.equal(f.dlpFindingIdentifierLabel('社員番号'), '社員番号');
  assert.match(src, /text: dlpFindingIdentifierLabel\(id\) \+ " \(" \+ byId\[id\] \+ "\)"/);
  assert.match(src, /uiBadge\(dlpFindingIdentifierLabel\(id\), "warn"\)/);
});
