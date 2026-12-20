import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

// A rule limited by the source's risk says so in the list, beside its access.
const source = readFileSync(new URL('./rules.js', import.meta.url), 'utf8');
const fn = name => { const s = source.indexOf('function ' + name + '('); return source.slice(s, source.indexOf('\n}\n', s) + 3); };

for (const lang of ['en', 'ja']) {
  test(`the risk gate is named in the list (${lang})`, () => {
    const context = vm.createContext({bl: v => v[lang]});
    vm.runInContext(fn('ruleRiskGateLabel'), context);
    assert.equal(context.ruleRiskGateLabel(''), '');
    assert.equal(context.ruleRiskGateLabel(undefined), '');
    assert.match(context.ruleRiskGateLabel('high'), lang === 'ja' ? /高以上/ : /High risk or higher/);
    assert.match(context.ruleRiskGateLabel('medium'), lang === 'ja' ? /中以上/ : /Medium risk or higher/);
    assert.match(context.ruleRiskGateLabel('critical'), lang === 'ja' ? /重大/ : /Critical risk/);
  });
}

test('the access cell carries the risk gate badge', () => {
  const row = fn('authoredRow');
  assert.match(row, /const gate = ruleRiskGateLabel\(r\.risk_at_least\);/);
  assert.match(row, /accessCell\.appendChild\(uiBadge\(gate, "warn"\)\)/);
});
