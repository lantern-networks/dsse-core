import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';
const read = (f) => readFileSync(new URL('./' + f, import.meta.url), 'utf8');

// SaaS Tenant Restriction said "Off" for a service that an Internet Access rule was restricting (0.6.0).
async function states(rulesReply) {
  const c = vm.createContext({ bl: (x) => x.en, uiBadge: (text) => text, apiFetch: async () => rulesReply });
  const restrictable = read('rules.js').match(/const RULE_RESTRICTABLE = \{[\s\S]*?\n\};/)[0];
  vm.runInContext(restrictable + '\n' + read('tenant_restriction.js'), c);
  return vm.runInContext(`(async () => { const r = await trProvidersRestrictedByRules();
    return ["anthropic_claude", "openai_chatgpt"].map((provider) => trStateBadge({ provider, managed: true, value_configured: true }, r))
      .concat(trStateBadge({ provider: "google_workspace", managed: true, active: true }, r), trStateBadge({ provider: "microsoft_365", managed: true }, r)); })()`, c);
}
const rule = (status, restrict) => ({ status, destination: ['bi-grp-anthropic'], action: { access: 'allow', saas_tenant_restriction: restrict } });

test('a service an active rule restricts is shown as on in rules', async () => {
  assert.deepEqual([...await states({ ok: true, body: [rule('active', true)] })], ['On in rules', 'Off', 'On for the whole tenant', 'Not configured']);
});
test('a disabled rule and a rule without the restriction do not count', async () => {
  assert.equal((await states({ ok: true, body: [rule('disabled', true), rule('active', false)] }))[0], 'Off');
});
test('when the rules cannot be read, the screen says only what it knows', async () => {
  assert.equal((await states({ ok: false, status: 403 }))[0], 'Off for the whole tenant');
});
test('the rule list names a built-in service as the picker does, and a group by its own name', async () => {
  const c = vm.createContext({ bl: (x) => x.en, apiFetch: async (_m, path) => ({ ok: true, body: path.endsWith('groups')
    ? [{ id: 'bi-grp-openai', alias: 'openai', built_in: true }, { id: 'g1', alias: 'openai' }] : [] }) });
  vm.runInContext(read('effective_policy.js') + '\n' + read('rules.js'), c);
  const got = await vm.runInContext('catalogIndex().then((i) => i.aliasByID)', c);
  assert.equal(got['bi-grp-openai'], 'ChatGPT');
  assert.equal(got.g1, 'openai');
});
