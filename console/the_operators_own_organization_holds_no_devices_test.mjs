import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

// The server refuses to enrol a device into the operator's own organization (2026-09-04). Its navigation no longer
// offers device, rule, app, site or people screens there, and the operator's home says where own devices go.
const app = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
const home = readFileSync(new URL('./operatorhome.js', import.meta.url), 'utf8');

test('the operator\'s own organization offers no device or rule screens', () => {
  const at = app.indexOf('{ t: { en: "Your own organization", ja: "自社のテナント" }');
  assert.ok(at > 0);
  const ids = JSON.parse(app.slice(app.indexOf('ids: [', at) + 5, app.indexOf(']', app.indexOf('ids: [', at)) + 1));
  // The built-in bypass list sits beside the interception settings: its signed updates are the deployment's.
  assert.deepEqual(ids, ['tenant-settings', 'vlan', 'inspection-posture', 'predefined-catalog', 'dns']);
  for (const gone of ['enrolled', 'enrolment-tokens', 'agent-profile', 'egress-rules', 'eastwest-rules', 'apps', 'sites', 'identities', 'idp']) {
    assert.ok(!ids.includes(gone), gone);
  }
});

test('the operator\'s home says own devices go in a tenant of their own', () => {
  assert.match(home, /data-own-devices-note/);
  assert.match(home, /専用のテナントを作って登録してください/);
  assert.match(home, /create a tenant in Tenants/);
});
