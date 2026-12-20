import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

const certs = readFileSync(new URL('./certs.js', import.meta.url), 'utf8');

function load(lang = 'ja') {
  const start = certs.indexOf('const PKI_WAIT_FOR_DEVICES');
  const end = certs.indexOf('// pkiWaitingFor turns', start);
  const context = {bl: (v) => v[lang]};
  vm.runInNewContext(certs.slice(start, end) + '\nthis.f = pkiRefusalText; this.detail = pkiRefusalDetail; this.refused = pkiRefused;', context);
  return context;
}
function refusal(body, status, lang = 'ja') {
  return load(lang).f(body, status);
}

// 2026-12-05: the switch's refusal reached a Japanese screen as its internal code, in English.
test('a device that has not taken the latest information is named, in words', () => {
  const text = refusal({error: 'pki_adoption_not_current: labmac-mini has no fresh report for current serial 1796452583782 after rotation'}, 409);
  assert.ok(text.includes('labmac-mini'), text);
  assert.ok(!text.includes('pki_') && !text.includes('serial'), text);
  assert.ok(refusal({error: 'pki_adoption_not_current: x has no fresh report'}, 409, 'en').startsWith('Not every device'));
});

test('regions not checked yet are said as such', () => {
  const text = refusal({error: 'pki_distribution_missing: a region is not announcing every required CA'}, 409);
  assert.ok(text.includes('リージョン') && !text.includes('pki_'), text);
});

// 2026-12-12: the code at the end of the sentence, and every other refusal on the screen printed as the server's
// English, were found writing the help. The Japanese sentence says what happened; the server's words are kept for
// the tooltip, where whoever is asked to help will look.
test('any other code is "not yet", with the code kept for the tooltip', () => {
  const text = refusal({error: 'pki_history_regression: something'}, 409);
  assert.ok(text.includes('まだこの操作はできません') && !text.includes('pki_'), text);
  assert.match(load().detail({error: 'pki_history_regression: something'}, 409), /pki_history_regression: something \(HTTP 409\)/);
});

test('a refusal without a code is said by its kind on the Japanese screen, as the server wrote it on the English one', () => {
  for (const [status, words] of [[401, /もう一度サインイン/], [403, /^この操作をする権限がありません。$/], [404, /見つかりませんでした/],
    [409, /いまの状態では実行できませんでした/], [400, /^サーバーが受け付けませんでした。$/], [500, /^反映されたかどうか確かめられませんでした。/],
    [0, /^反映されたかどうか確かめられませんでした。/], [502, /^サーバーが一時的に応答できませんでした。/]]) {
    const text = refusal({error: 'plain words from elsewhere'}, status);
    assert.match(text, words, String(status));
    assert.doesNotMatch(text, /[A-Za-z]/, text);
  }
  assert.equal(refusal({error: 'plain words from elsewhere'}, 500, 'en'), 'plain words from elsewhere');
  assert.equal(refusal(null, 502, 'en'), 'HTTP 502');
  const form = load().f({error: 'x509: malformed'}, 400, {en: 'Not accepted.', ja: 'この証明書を受け付けませんでした。'});
  assert.equal(form, 'この証明書を受け付けませんでした。');
});

test('a refused act shows the sentence, and the server\'s words on its tooltip', () => {
  const context = load();
  const toasts = [], host = {lastElementChild: null};
  context.uiToast = (message, kind) => { toasts.push({message, kind}); host.lastElementChild = {}; };
  context.document = {querySelector: (selector) => (selector === '.ui-toasts' ? host : null)};
  context.refused({status: 403, body: {error: 'admin.enrollment.write required'}});
  assert.deepEqual(toasts, [{message: 'この操作をする権限がありません。', kind: 'err'}]);
  assert.equal(host.lastElementChild.title, 'admin.enrollment.write required (HTTP 403)');
});

test('the movement card says its refusals through it', () => {
  const at = certs.indexOf('function pkiMovementCard(opts)');
  const card = certs.slice(at, certs.indexOf('\n}\n', at));
  assert.ok(card.includes('pkiRefused(r)'), 'pkiMovementCard shows the raw error again');
  assert.ok(!card.includes('r.body.error'), 'pkiMovementCard reads the raw error again');
});

test('no act on the Certificates screen prints the server\'s refusal as it came', () => {
  assert.doesNotMatch(certs, /uiToast\(\(?\(?r{1,2}\.body && \(?r{1,2}\.body\.error/);
  assert.doesNotMatch(certs, /const msg = \(r\.body && r\.body\.error\) \|\| \("HTTP "/);
});

// E8 of 2026-12-05: the readiness was read from one Edge, which sees only the devices reporting to it.
test('whether devices are ready for the next root is read from the control plane', () => {
  const app = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  const start = app.indexOf('const CP_AUTHORED_READS = [');
  const end = app.indexOf('\n}\n', app.indexOf('function cpAuthoredRead(method, path)')) + 3;
  const context = {};
  vm.runInNewContext(app.slice(start, end) + '\nthis.f = cpAuthoredRead;', context);
  assert.equal(context.f('GET', '/admin/interception-authority-rotation'), true);
});
