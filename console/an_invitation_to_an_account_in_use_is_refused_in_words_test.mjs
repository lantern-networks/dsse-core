import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

// Inviting the address of an administrator who has signed in no longer resets their account; the server
// refuses with a code, and the screen says what to do in the reader's language instead of the server's English.
for (const lang of ['en', 'ja']) {
  test(`the administrators screen names the refusal of an account in use (${lang})`, () => {
    const context = vm.createContext({bl: value => value[lang], el: () => ({}), uiToast: () => {}, apiFetch: async () => ({})});
    vm.runInContext(readFileSync(new URL('./administrators.js', import.meta.url), 'utf8'), context);
    const refused = context.adminInviteRefusal({status: 409, body: {code: 'account_in_use', error: 'this address is already an administrator here'}});
    assert.match(refused, lang === 'ja' ? /すでにサインインを済ませています/ : /already signed in/);
    assert.doesNotMatch(refused, /already an administrator here/);
    // Other refusals are worded too, not passed through in the server's English.
    assert.equal(context.adminInviteRefusal({status: 400, body: {error: 'a valid email is required'}}),
      lang === 'ja' ? '正しいメールアドレスを入力してください。' : 'Enter a valid email address.');
  });
}

// The call sites, not only the helper: the invite dialog and New link both say it.
test('the invite dialog and New link both use the refusal words', () => {
  const source = readFileSync(new URL('./administrators.js', import.meta.url), 'utf8');
  assert.match(source, /const msg = adminInviteRefusal\(rr\);/);
  assert.match(source, /r\.body\.code === "account_in_use"\) \? adminInviteRefusal\(r\)/);
});

test('the operators screen names the refusal of an account in use', () => {
  const source = readFileSync(new URL('./operators.js', import.meta.url), 'utf8');
  const at = source.indexOf('"account_in_use"');
  assert.ok(at > 0, 'operators.js reads the refusal code');
  assert.match(source.slice(at, at + 400), /すでにサインインを済ませています/);
});
