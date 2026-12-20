import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

// An IdP that reports neither the assurance level nor the methods (Google, usually Entra) did not report a
// password: the row says nothing was reported rather than "Password (single factor)".
const source = readFileSync(new URL('./grants.js', import.meta.url), 'utf8');
const fn = name => { const s = source.indexOf('function ' + name + '('); return source.slice(s, source.indexOf('\n}\n', s) + 3); };

for (const lang of ['en', 'ja']) {
  test(`an approval with nothing reported is not called a password (${lang})`, () => {
    const context = vm.createContext({bl: v => v[lang], AMR_LABELS: {pwd: {en: 'Password', ja: 'パスワード'}, mfa: {en: 'Multi-factor', ja: '多要素'}}});
    vm.runInContext(fn('acrMeaning') + fn('signInMethod'), context);
    const nothing = lang === 'ja' ? 'IdP からの情報なし' : 'Not reported by the IdP';
    assert.equal(context.signInMethod({}), nothing);
    assert.equal(context.acrMeaning('').label[lang], nothing);
    assert.equal(context.acrMeaning('1').label[lang], lang === 'ja' ? 'パスワードのみ' : 'Password (single factor)');
    assert.equal(context.signInMethod({amr: ['pwd', 'mfa']}), lang === 'ja' ? 'パスワード + 多要素' : 'Password + Multi-factor');
  });
}
