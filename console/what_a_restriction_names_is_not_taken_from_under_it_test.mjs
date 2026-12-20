import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

// Deleting a server or group, or unpublishing or deleting an application, that a deny or sign-in rule names is
// refused (409 restriction_in_use): it would have left those rules applying to nothing. The screens name the
// rules in the reader's language, and their confirmations no longer promise what does not happen.
const ui = readFileSync(new URL('./ui.js', import.meta.url), 'utf8');
const refusal = {status: 409, body: {code: 'restriction_in_use', rules: ['No database from laptops', 'Contractors sign in']}};

for (const lang of ['en', 'ja']) {
  test(`a restriction refusal names the rules (${lang})`, () => {
    const start = ui.indexOf('function uiRestrictionRefusal(r) {');
    const end = ui.indexOf('\n}\n', start) + 3;
    const context = vm.createContext({bl: v => v[lang]});
    vm.runInContext(ui.slice(start, end), context);
    const said = context.uiRestrictionRefusal(refusal);
    assert.match(said, /No database from laptops/);
    assert.match(said, /Contractors sign in/);
    assert.equal(context.uiRestrictionRefusal({status: 409, body: {code: 'other'}}), null);
    assert.equal(context.uiRestrictionRefusal({status: 404, body: {}}), null);
  });
}

test('every screen that deletes what a rule names says the refusal', () => {
  const assets = readFileSync(new URL('./assets.js', import.meta.url), 'utf8');
  const apps = readFileSync(new URL('./applications.js', import.meta.url), 'utf8');
  assert.equal((assets.match(/uiToast\(uiRestrictionRefusal\(r\) \|\| assetsRefusal\(r\), "err"\)/g) || []).length, 2, 'server and group delete');
  const writeError = apps.slice(apps.indexOf('function applicationWriteError(r) {'), apps.indexOf('function applicationPublishConfirmed'));
  assert.match(writeError, /uiRestrictionRefusal\(r\)/);
  assert.doesNotMatch(apps, /ユーザーは、コネクターを通してこのアプリを使えなくなります/);
  assert.doesNotMatch(apps, /Users will no longer be able to reach this app through the connector/);
});
