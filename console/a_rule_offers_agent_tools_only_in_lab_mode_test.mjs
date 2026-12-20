import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

// The tool list an agent rule carries takes effect only through the tool-call decision route, which a node
// registers only in lab mode. A deployment not in lab mode does not offer it on the rule editor (as People &
// Service Accounts does not offer Allowed tools or Delegations there).
const source = readFileSync(new URL('./rules.js', import.meta.url), 'utf8');

test('the rule editor knows lab mode from the session', () => {
  for (const [session, want] of [[undefined, false], [{}, false], [{ lab_mode: false }, false], [{ lab_mode: true }, true]]) {
    const c = vm.createContext({ bl: x => x.en, idpSession: session });
    vm.runInContext(source, c);
    assert.equal(c.rulesLabMode(), want, JSON.stringify(session));
  }
});

test('the agent tool list is shown only in lab mode', () => {
  const sync = /function syncAgent\(\) \{([^}]*)\}/.exec(source);
  assert.ok(sync, 'syncAgent is where the tool list is shown or hidden');
  assert.match(sync[1], /rulesLabMode\(\)/);
  assert.match(sync[1], /hasAgentSource\(\)/);
});
