import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// An inspection authority that ends soon is named where an operator looks: the tenants list's badge and the
// tenant's own setup row. The day it ends, every device of the tenant is refused.
function setupContext(answerForPlane, lang = 'en') {
  const badges = [];
  const context = vm.createContext({
    apiFetch: async (_method, _path, _body, plane) => ({ok: true, body: answerForPlane[plane]}),
    bl: labels => labels[lang],
    uiBadge: (text, tone) => { badges.push({text, tone}); return {text, tone}; },
  });
  vm.runInContext(readFileSync(new URL('./organizationsetup.js', import.meta.url), 'utf8'), context);
  return context;
}

const done = (key, values) => ({key, state: 'done', blocking: true, values});
const planes = inspection => ({
  control: {tenant_id: 'acme', measured_on: 'cp', items: [done('registry')]},
  edge: {tenant_id: 'acme', measured_on: 'edge', items: [done('device_identity', {count: 1}), inspection]},
});

test('an inspection authority that ends soon is named in the list and in its row', async () => {
  const soon = done('inspection_authority', {root: 'Acme Interception Root', ends_at: '2028-11-27T00:23:17Z', days_left: 12, ending_soon: true});
  const context = setupContext(planes(soon));
  const summary = await context.organizationSetupMerged('acme');
  assert.equal(summary.operational, 'yes');
  assert.equal(summary.ending.length, 1);
  const badge = context.organizationSetupBadge(summary);
  assert.equal(badge.tone, 'warn');
  assert.match(badge.text, /stops in 12 days/);
  const row = context.setupDetail(summary.items.find(i => i.key === 'inspection_authority'));
  assert.match(row, /^Acme Interception Root — expires in 12 days \(2028-11-27\)\. When it does, this tenant's devices can no longer connect$/);

  const ja = setupContext(planes(soon), 'ja');
  const jaSummary = await ja.organizationSetupMerged('acme');
  assert.match(ja.organizationSetupBadge(jaSummary).text, /あと 12 日で停止/);
  assert.match(ja.setupDetail(jaSummary.items.find(i => i.key === 'inspection_authority')), /あと 12 日で期限切れ：2028-11-27。切れると、このテナントの端末はつながらなくなります/);
});

test('an authority with time left, or an answer that does not say when, reads as before', async () => {
  for (const values of [
    {root: 'Acme Interception Root', ends_at: '2030-10-22T12:00:00Z', days_left: 720, ending_soon: false},
    {root: 'Acme Interception Root'},
    {root: 'Acme Interception Root', ending_soon: true},
    {root: 'Acme Interception Root', ending_soon: true, days_left: '12', ends_at: '2028-11-27T00:23:17Z'},
    {root: 'Acme Interception Root', ending_soon: true, days_left: 12, ends_at: 'soon'},
    {root: 'Acme Interception Root', ending_soon: 'true', days_left: 12, ends_at: '2028-11-27T00:23:17Z'},
  ]) {
    const context = setupContext(planes(done('inspection_authority', values)));
    const summary = await context.organizationSetupMerged('acme');
    assert.equal(summary.ending.length, 0);
    const badge = context.organizationSetupBadge(summary);
    assert.equal(badge.tone, 'ok');
    assert.equal(context.setupDetail(summary.items.find(i => i.key === 'inspection_authority')), 'Acme Interception Root');
  }
});

test('one day is one day, and what is not working yet still says so first', async () => {
  const context = setupContext(planes(done('inspection_authority', {root: 'R', ends_at: '2028-11-27T00:23:17Z', days_left: 1, ending_soon: true})));
  const summary = await context.organizationSetupMerged('acme');
  assert.match(context.organizationSetupBadge(summary).text, /stops in 1 day$/);
  const broken = setupContext({
    control: {tenant_id: 'acme', measured_on: 'cp', items: [done('registry')]},
    edge: {tenant_id: 'acme', measured_on: 'edge', items: [
      {key: 'device_identity', state: 'missing', blocking: true, values: {count: 0}},
      done('inspection_authority', {root: 'R', ends_at: '2028-11-27T00:23:17Z', days_left: 5, ending_soon: true})]},
  });
  const brokenSummary = await broken.organizationSetupMerged('acme');
  assert.match(broken.organizationSetupBadge(brokenSummary).text, /not working yet/);
});
