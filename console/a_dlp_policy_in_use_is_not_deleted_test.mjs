import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

// A policy an Internet Access rule selects is refused by the server (409 policy_in_use) with the rules' names;
// the screen says which rules and what to do, in the reader's language, and no longer promises that deleting
// stops DLP on them.
for (const lang of ['en', 'ja']) {
  test(`deleting a DLP policy a rule selects names the rules (${lang})`, async () => {
    const source = readFileSync(new URL('./dlppolicies.js', import.meta.url), 'utf8');
    const toasts = [], confirmations = [];
    const start = source.indexOf('  async function remove(p) {');
    const end = source.indexOf('\n  }\n', start) + 4;
    const context = vm.createContext({
      bl: v => v[lang], uiToast: (m, k) => toasts.push({m, k}), render: () => {}, _policies: [],
      uiConfirm: async spec => { confirmations.push(spec); return true; },
      apiFetch: async () => ({ok: false, status: 409, body: {code: 'policy_in_use', rules: ['Uploads to file sharing', 'Personal mail']}}),
    });
    vm.runInContext(readFileSync(new URL('./dlplibrary.js', import.meta.url), 'utf8'), context);
    vm.runInContext(source.slice(start, end) + '\nthis.remove = remove;', context);
    await context.remove({id: 'p1', name: 'Protect'});
    assert.doesNotMatch(confirmations[0].body, lang === 'ja' ? /適用されなくなります/ : /no longer apply DLP/);
    assert.equal(toasts.length, 1);
    assert.equal(toasts[0].k, 'err');
    assert.match(toasts[0].m, /Uploads to file sharing/);
    assert.match(toasts[0].m, /Personal mail/);
    assert.match(toasts[0].m, lang === 'ja' ? /「なし」/ : /None/);
    assert.doesNotMatch(toasts[0].m, /HTTP 409/);
  });
}
