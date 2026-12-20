// Two sentences that claimed more than the product does: erasing a tenant's records does not reach logs already
// moved to the external archive (docs/tenant-erasure-recovery.md; the footprint names the archive as not counted),
// and a connector that loses one entrance reconnects through another while connections open at that moment are
// cut (docs/connector.md, Region failover).
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

const read = name => readFileSync(new URL('./' + name, import.meta.url), 'utf8');

test('the erase dialog says logs already in the external archive are not erased by it', () => {
  for (const [lang, said] of [['ja', '外部アーカイブに退避済みのログは、この操作では消去されません。'], ['en', 'Logs already moved to the external archive are not erased by this.']]) {
    let modal;
    const el = (tag, props = {}, children = []) => ({tag, ...props, children: [children].flat(Infinity).filter(Boolean)});
    const c = vm.createContext({bl: x => x[lang], el, document: {createTextNode: t => ({text: t})},
      uiField: () => ({el: {querySelector: () => null}, focus() {}}), uiModal: spec => { modal = spec; return {close() {}}; }});
    vm.runInContext(read('organizations.js'), c);
    c.confirmOrgErasure({tenant_id: 'tenant_x', display_name: 'X Corp'});
    const text = modal.body.map(n => n.text || '').join(' ');
    assert.ok(text.includes(said), text);
  }
});

test('the connector entrances do not promise that losing one cuts nothing', () => {
  const src = read('sites.js');
  assert.match(src, /どれか1つが応答しなくなると、コネクターはほかの接続先につなぎ直します。そのとき、通信中の接続は切れます。/);
  assert.match(src, /the connector reconnects through another; connections open at that moment are cut\./);
  assert.doesNotMatch(src, /このサイトの接続は切れません|Losing one does not take this location off the network/);
});
