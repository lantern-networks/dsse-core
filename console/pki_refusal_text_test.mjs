import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

const certs = readFileSync(new URL('./certs.js', import.meta.url), 'utf8');

function refusal(body, status, lang = 'ja') {
  const start = certs.indexOf('const PKI_WAIT_FOR_DEVICES');
  const end = certs.indexOf('// pkiWaitingFor turns', start);
  const context = {bl: (v) => v[lang]};
  vm.runInNewContext(certs.slice(start, end) + '\nthis.f = pkiRefusalText;', context);
  return context.f(body, status);
}

// 2026-12-05: the switch's refusal reached a Japanese screen as its internal code, in English.
test('a device that has not taken the latest information is named, in words', () => {
  const text = refusal({error: 'pki_adoption_not_current: shinnomac-mini has no fresh report for current serial 1796452583782 after rotation'}, 409);
  assert.ok(text.includes('shinnomac-mini'), text);
  assert.ok(!text.includes('pki_') && !text.includes('serial'), text);
  assert.ok(refusal({error: 'pki_adoption_not_current: x has no fresh report'}, 409, 'en').startsWith('Not every device'));
});

test('regions not checked yet are said as such', () => {
  const text = refusal({error: 'pki_distribution_missing: a region is not announcing every required CA'}, 409);
  assert.ok(text.includes('地域') && !text.includes('pki_'), text);
});

test('any other code is "not yet", with the code kept for whoever helps', () => {
  const text = refusal({error: 'pki_history_regression: something'}, 409);
  assert.ok(text.includes('まだこの操作はできません') && text.includes('pki_history_regression'), text);
  assert.equal(refusal({error: 'plain words from elsewhere'}, 500), 'plain words from elsewhere');
  assert.equal(refusal(null, 502), 'HTTP 502');
});

test('the movement card says its refusals through it', () => {
  assert.ok(certs.includes('uiToast(pkiRefusalText(r.body, r.status), "err")'),
    'pkiMovementCard shows the raw error again');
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
