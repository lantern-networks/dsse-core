import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

// A tenant with no interception CA of its own is inspected under the deployment's own root: the signing path
// has done so since 2026-08-28. The Certificates card told its administrator "not intercepted" until the
// server's answer and this card were corrected. Who can read a tenant's HTTPS is what this card is for.
const source = readFileSync(new URL('./certs.js', import.meta.url), 'utf8');

test('the server answer deployment_root is said as inspected under the deployment root', () => {
  const at = source.indexOf('deployment_root: {');
  assert.ok(at > 0, 'certs.js names the deployment_root answer');
  const entry = source.slice(at, source.indexOf('},', source.indexOf('ja:', at)) + 2);
  assert.match(entry, /配備共通のルート CA で傍受しています/);
  assert.match(entry, /inspected under this deployment's own root/);
});

test('with no custody answer, a tenant with no CA of its own is not told it is not intercepted', () => {
  const at = source.indexOf(': answered && !hasOwn');
  assert.ok(at > 0);
  const branch = source.slice(at, source.indexOf('})', at));
  assert.match(branch, /配備共通のルート CA で傍受しています/);
  assert.doesNotMatch(branch, /傍受していません/);
  assert.doesNotMatch(branch, /not inspected/);
});
