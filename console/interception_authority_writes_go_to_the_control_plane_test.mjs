import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

// 2026-12-06: "make the next CA", pressed right after granting time inside the organization, went to the Edge,
// which checked the grant before saying the authority is the control plane's — and the Edge hears of a grant
// with its configuration, after the screen had stopped asking again. Every write to an organization's
// interception authority goes straight to the control plane, which recorded the grant.
const app = readFileSync(new URL('./app.js', import.meta.url), 'utf8');

function load() {
  const calls = [];
  const c = vm.createContext({
    localStorage: {getItem: () => ''}, bl: (x) => x.en, uiConfirm: async () => true, uiToast: () => {},
    fetch: async (url, opts) => {
      calls.push({url, method: opts.method});
      return {ok: true, status: 200, text: async () => '{}'};
    },
  });
  vm.runInContext(app.slice(app.indexOf('const CP_AUTHORED_WRITES = ['), app.indexOf('// Rendering')), c);
  return {c, calls};
}

for (const path of [
  '/admin/tenant-interception-authority',
  '/admin/tenant-interception-authority/promote',
  '/admin/tenant-interception-authority/root-crl',
  '/admin/tenant-interception-authority/revoke-delegation',
  '/admin/tenant-interception-authority/withdraw-incoming',
]) {
  test(`POST ${path} is sent to the control plane`, async () => {
    const {c, calls} = load();
    await c.apiFetch('POST', path, {make_next: true});
    assert.equal(calls.length, 1);
    assert.ok(calls[0].url.startsWith('/control/'), `went to ${calls[0].url}`);
  });
}

test('the read of the interception authority is not moved by this', async () => {
  const {c, calls} = load();
  await c.apiFetch('GET', '/admin/interception-intermediate');
  assert.ok(!calls[0].url.startsWith('/control/'), `went to ${calls[0].url}`);
});
