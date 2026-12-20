import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

// Turning off the last built-in allow denies every connection no rule allows. Internet Access asks first; the
// reference list on Policy decision check now asks too.
const source = readFileSync(new URL('./effective_policy.js', import.meta.url), 'utf8');

test('the last built-in allow is recognised as the last one', () => {
  const start = source.indexOf('function epAnotherBuiltInAllow(policies, p) {');
  const context = vm.createContext({});
  vm.runInContext(source.slice(start, source.indexOf('\n}\n', start) + 3), context);
  const a = {source: 'built_in', policy_id: 'a', decision: 'allow', status: 'active'};
  const b = {source: 'built_in', policy_id: 'b', decision: 'allow', status: 'active'};
  const deny = {source: 'built_in', policy_id: 'd', decision: 'deny', status: 'active'};
  const authored = {source: 'authored', policy_id: 'r', decision: 'allow', status: 'active'};
  assert.equal(context.epAnotherBuiltInAllow([a, b], a), true);
  assert.equal(context.epAnotherBuiltInAllow([a, {...b, status: 'disabled'}, deny, authored], a), false);
});

test('the reference list asks before turning the last one off', () => {
  const click = source.slice(source.indexOf('tg.addEventListener("click", async () => {'), source.indexOf('stCell.appendChild(tg);'));
  assert.match(click, /!disabled && p\.decision === "allow" && !epAnotherBuiltInAllow\(policies, p\)/);
  assert.ok(click.indexOf('uiConfirm(') < click.indexOf('apiFetch("POST"'), 'asks before it writes');
});
