import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

// "Do not inspect it" on Inspection Settings writes an Internet Access rule, and such a rule decides access as
// well as interception. It was written at priority 60, ahead of the tenant's own rules, so not inspecting
// Google media let YouTube past a deny. New presets use the server's systemBypassFloorPriority.
const source = readFileSync(new URL('./effective_policy.js', import.meta.url), 'utf8');
const server = readFileSync(new URL('../cmd/dsse-edge/effective_egress_admin.go', import.meta.url), 'utf8');

test('the bypass rule is written at the server bypass floor', () => {
  const floor = Number(/const systemBypassFloorPriority = (\d+)/.exec(server)[1]);
  const priority = Number(/const POSTURE_BYPASS_PRIORITY = (\d+);/.exec(source)[1]);
  assert.equal(priority, floor);
  assert.ok(priority > 100, 'authored rules default to 100 and must come first');
  const post = source.slice(source.indexOf('apiFetch("POST","/admin/rules",{plane:"egress"'));
  assert.match(post.slice(0, 200), /priority:POSTURE_BYPASS_PRIORITY/);
  assert.doesNotMatch(source, /priority:60\b/);
});

const group = 'google_optimize';
const preset = {
  id: 'rule-12', name: 'Bypass: ' + group, tenant_id: 'customer', plane: 'egress', status: 'active',
  priority: 60, source: ['*'], destination: ['bi-grp-' + group], action: {access: 'allow', inspection: 'bypass'},
};

async function render(rules) {
  const context = vm.createContext({
    bl: words => words.en,
    el: (tag, attrs, children = []) => ({tag, ...attrs, children, addEventListener() {}}),
    uiBadge: text => ({text}),
    async apiFetch(method, path) {
      assert.equal(method, 'GET', 'opening Inspection Settings must not modify existing rules');
      assert.equal(path, '/admin/rules?plane=egress');
      return {ok: true, body: rules};
    },
  });
  vm.runInContext(source, context);
  const tree = await context.buildSaasBypassSection({tenant_id: 'customer', saas_bypass_groups: [{name: group}]}, {});
  const text = node => [node?.text, ...(node?.children || []).flatMap(text)].filter(Boolean);
  return text(tree).join('\n');
}

test('the earlier service preset is a review candidate and only named matching restrictions are listed', async () => {
  const deny = {...preset, id: 'r-deny', name: 'Block downloads', priority: 100, action: {access: 'deny', inspection: 'inspect'}};
  const verify = {...deny, id: 'r-verify', name: 'Verify contractors', priority: 101, source: ['contractors'], destination: ['*'],
    action: {access: 'authenticate', inspection: 'inspect'}};
  const text = await render([preset, deny, verify, {...deny, id: 'earlier', priority: 10},
    {...deny, id: 'other-destination', destination: ['elsewhere']}, {...deny, id: 'disabled', status: 'disabled'}]);
  assert.match(text, /rule-12.*Priority 60.*matches an earlier service preset/);
  assert.match(text, /Block downloads \(r-deny\).*Deny, priority 100/);
  assert.match(text, /Verify contractors \(r-verify\).*Verify, priority 101/);
  assert.doesNotMatch(text, /\(earlier\)|other-destination|\(disabled\)/);
  assert.match(text, /edit this rule and set its priority to 900000/);
});

test('a candidate is visible without claiming a conflict, for either historical writer', async () => {
  for (const candidate of [preset, {...preset, id: 'optimize-bypass-' + group, name: 'Optimize bypass: ' + group}]) {
    const text = await render([candidate]);
    assert.match(text, /matches an earlier service preset/);
    assert.doesNotMatch(text, /This Allow is evaluated before these rules/);
  }
});

test('custom names, targets, conditions and priorities never receive a migration recommendation', async () => {
  for (const patch of [
    {id:'operator-choice'}, {name: 'My allow'}, {priority: 900000}, {source: ['specific-device']},
    {destination: [...preset.destination, 'another']}, {service_id: 'custom'}, {risk_at_least: 'high'},
    {allowed_tool_ids: ['tool']}, {action: {...preset.action, require_workload_attestation: true}},
    {status: 'disabled'},
  ]) {
    assert.doesNotMatch(await render([{...preset, ...patch}]), /earlier service preset/, JSON.stringify(patch));
  }
});

test('rules from a different or unidentified tenant are not attributed to this organization', async () => {
  for (const tenant_id of ['other', undefined]) {
    await assert.rejects(render([{...preset, tenant_id}]), /Invalid service rules/);
  }
});
