// The rule editor offers the company-account choices only where they do something, and saves only what it shows.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('./rules.js', import.meta.url), 'utf8');
function fields(action, registered, reply) {
  const made = {};
  const ctx = vm.createContext({
    bl: (t) => t.ja, el: () => ({}), apiFetch: async () => reply,
    uiField: (spec) => (made[spec.name] = { value: spec.value, error: '', el: { style: {} }, get() { return this.value; }, setError(m) { this.error = m; } }),
  });
  vm.runInContext(source, ctx);
  const f = ctx.ruleCompanyAccountFields(action);
  f.setRegistered(registered);
  const sync = (over) => f.sync({ destinations: ['bi-grp-anthropic'], access: 'allow', inspection: 'inspect', dlp: 'p', ...over });
  const saved = () => { const a = { dlp: { policy_id: 'p' } }; f.apply(a); return JSON.parse(JSON.stringify(a)); };
  return { ctx, made, sync, saved, shown: () => [made.saasrestriction, made.companyrecordonly].map((x) => x.el.style.display !== 'none') };
}
const both = { saas_tenant_restriction: true, dlp: { policy_id: 'p', company_account_record_only: true } };
const plain = { dlp: { policy_id: 'p' } };

test('a saved rule shows both choices and saves them again', () => {
  const f = fields(both, ['anthropic_claude']);
  assert.equal(f.sync(), true);
  assert.deepEqual(f.shown(), [true, true]);
  assert.deepEqual(f.saved(), both);
});

test('where a choice does nothing it is hidden and not saved', () => {
  for (const over of [{ destinations: [] }, { destinations: ['*'] }, { destinations: ['bi-grp-anthropic', 'bi-grp-slack'] }, { destinations: ['constructor'] }, { access: 'deny' }, { inspection: 'bypass' }]) {
    const f = fields(both, []);
    assert.equal(f.sync(over), true);
    assert.deepEqual(f.shown(), [false, false], JSON.stringify(over));
    assert.deepEqual(f.saved(), plain, JSON.stringify(over));
  }
  const all = ['anthropic_claude', 'google_workspace', 'microsoft_365', 'openai_chatgpt'];
  for (const [over, second] of [[{ dlp: '' }, false], [{ destinations: ['bi-grp-google_workspace'] }, false], [{ destinations: ['bi-grp-google_workspace', 'bi-grp-openai'] }, true], [{ destinations: ['bi-grp-microsoft_365'] }, true]]) {
    const f = fields(both, all);
    assert.equal(f.sync(over), true);
    assert.deepEqual(f.shown(), [true, second], JSON.stringify(over));
    assert.equal(f.saved().dlp.company_account_record_only, second || undefined);
  }
  const f = fields({ dlp: { policy_id: 'p', company_account_record_only: true } }, all);
  f.sync();
  assert.deepEqual(f.shown(), [true, true], 'recording is offered without the restriction');
  assert.deepEqual(f.saved(), { dlp: { policy_id: 'p', company_account_record_only: true } });
});

test('a service whose accounts are not registered cannot be restricted, and is named', () => {
  const f = fields(both, ['openai_chatgpt']);
  assert.equal(f.sync({ destinations: ['bi-grp-anthropic', 'bi-grp-openai'] }), false);
  assert.match(f.made.saasrestriction.error, /登録してください（Anthropic Claude）/);
  f.made.saasrestriction.value = '';
  assert.equal(f.sync(), false);
  assert.equal(f.made.saasrestriction.error, '');
  assert.match(f.made.companyrecordonly.error, /登録してください（Anthropic Claude）/, 'recording needs the accounts too');
  f.made.companyrecordonly.value = false;
  assert.equal(f.sync({ destinations: ['bi-grp-anthropic', 'bi-grp-openai'] }), true);
  f.made.companyrecordonly.value = true;
  assert.equal(f.sync({ destinations: ['bi-grp-google_workspace', 'bi-grp-openai'] }), true, 'nothing is recorded apart at Google');
  assert.equal(fields(both, null).sync(), true, 'what could not be read is left to the server');
});

test('registered means every value the service needs', async () => {
  const rules = [{ provider: 'microsoft_365', managed: true, value_configured: true }, { provider: 'anthropic_claude', managed: true, value_configured: true }, { provider: 'openai_chatgpt', managed: true }];
  assert.deepEqual([...await fields({}, null, { ok: true, body: { rules } }).ctx.loadRuleRegisteredAccounts()], ['anthropic_claude']);
  rules[0].context_configured = true;
  assert.equal((await fields({}, null, { ok: true, body: { rules } }).ctx.loadRuleRegisteredAccounts()).length, 2);
  assert.equal(await fields({}, null, { ok: false, status: 403 }).ctx.loadRuleRegisteredAccounts(), null);
});
