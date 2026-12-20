// The connection test of a published app showed the server's English advice ("Add it to the connector
// reachable_routes …") and the raw "route" and "allow" on the Japanese screen (0.5.2 walk, 2026-12-11). The advice
// is given in the reader's language, by status and failing layer, and points at the screen that fixes it.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('./applications.js', import.meta.url), 'utf8');
function load(lang) {
  const context = vm.createContext({ bl: (x) => x[lang], el: () => ({}), document: {}, window: {}, console });
  vm.runInContext(source, context);
  return context;
}

test('the advice for each failing layer and status is in Japanese and names the screen', () => {
  const c = load('ja');
  const route = c.reachSuggestedAction({ status: 'ok', reachable: false, failure_layer: 'route',
    suggested_action: "Destination is outside the connector's reachable routes." });
  assert.match(route, /サイトの「ネットワーク」に追加してください/);
  for (const res of [{ status: 'no_connector' }, { status: 'no_tunnel' }, { status: 'probe_failed' },
    { status: 'ok', failure_layer: 'dns' }, { status: 'ok', failure_layer: 'tcp' }, { status: 'ok', failure_layer: 'tls' },
    { status: 'ok', failure_layer: 'http' }]) {
    const said = c.reachSuggestedAction({ ...res, suggested_action: 'server English' });
    assert.ok(said && !/server English|[A-Za-z]{6,}/.test(said.replace(/TCP|TLS|HTTP|DNS|Web/g, '')), JSON.stringify(res) + ' → ' + said);
  }
  assert.equal(c.reachSuggestedAction({ status: 'something_new', suggested_action: 'kept' }), 'kept');
  assert.equal(c.reachLayerLabel('route'), 'ルート');
  assert.equal(c.reachLayerLabel('tcp'), 'TCP');
  assert.equal(c.reachDecisionLabel('allow'), '許可');
  assert.equal(c.reachDecisionLabel('deny'), '拒否');
  assert.equal(c.reachDecisionLabel('require_reauthentication'), '本人確認を求める');
});

test('the dialog uses them, not the server fields', () => {
  assert.match(source, /reachLayerLabel\(res\.failure_layer\)/);
  assert.match(source, /const action = reachSuggestedAction\(res\);/);
  assert.match(source, /uiBadge\(reachDecisionLabel\(sim\.decision\)/);
  assert.doesNotMatch(source, /\+ res\.suggested_action, style/);
  assert.doesNotMatch(source, /uiBadge\(String\(sim\.decision/);
});

// An internal app served over plain HTTP read "failure layer: TLS" (0.5.2 walk, 2026-12-11). The connector now asks
// it over HTTP; the dialog says so instead of leaving a bare "—" on the TLS row.
test('a plain-HTTP answer is said, not left as a blank TLS row', () => {
  assert.match(source, /if \(probe\.tls && !probe\.tls\.attempted && probe\.http && probe\.http\.ok\) \{/);
  assert.match(source, /このアプリは、TLS を使わない HTTP で応答しました。/);
});

// The publish dialog says what the browser door does today (2026-12-11: the screen and the docs corrected).
test('publishing says the browser door is off unless turned on and what it relays', () => {
  assert.match(source, /インストーラーで作った配備では無効です/);
  assert.match(source, /HTTPS のアプリや、独自のサインインが必要なアプリは使えず、フォームも送信できません/);
});
