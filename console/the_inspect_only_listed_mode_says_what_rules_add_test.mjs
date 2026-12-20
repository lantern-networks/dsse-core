// "Inspect only what I list" also inspects what each tenant's Internet Access rules set to Inspect
// (policyrule.EgressInspectionHosts, tenant_inspection_patterns.go), and what is set not to be inspected wins
// (the Edge checks the bypass patterns first). The screen said only the list is inspected, and that an empty list
// inspects nothing.
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

const source = readFileSync(new URL('./effective_policy.js', import.meta.url), 'utf8');
const load = lang => { const c = vm.createContext({bl: x => x[lang], window: {}, document: {}}); vm.runInContext(source, c); return c; };

test('the note for "inspect only what I list" names the rules set to Inspect, and that exclusions still win', () => {
  assert.equal(load('ja').posturePlainNote({default_mode: 'bypass_default'}),
    '傍受するものの一覧に挙げたものと、「インターネットアクセス」のルールで「傍受する」としたものだけを傍受し、それ以外は中身を見ずに通します。「傍受しない」とした設定は、そのどちらよりも優先されます。サインインのサービスは傍受したままにしてください。外すと、どの会社のアカウントを使えるかの制限（SaaS テナント制限）が効かなくなります。');
  assert.match(load('en').posturePlainNote({default_mode: 'bypass_default'}), /and what Internet Access rules set to Inspect, is inspected/);
});

test('switching with an empty list does not say that nothing will be inspected', () => {
  assert.match(source, /傍受するのは、「インターネットアクセス」のルールで「傍受する」とした宛先だけになります。/);
  assert.match(source, /Only destinations that Internet Access rules set to Inspect will be decrypted/);
  assert.doesNotMatch(source, /何も傍受しなくなります|Nothing will be decrypted/);
});
