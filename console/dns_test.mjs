import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

const source = readFileSync(new URL('./dns.js', import.meta.url), 'utf8');

function render({editable, lang = 'en'}) {
  const calls = [], nodes = [], badges = [];
  const el = (tag, props = {}, children = []) => {
    const n = {tag, ...props, children: [].concat(children ?? []), style: {}, appendChild(x) { this.children.push(x); }, addEventListener() {}};
    nodes.push(n);
    return n;
  };
  const host = el('div');
  const context = vm.createContext({
    el, bl: x => x[lang], freshRender: () => () => true, uiState: () => {}, answeringForTheDeployment: () => editable,
    uiBadge: (...args) => { badges.push(args); return el('span'); },
    uiField: spec => ({el: el('input', {name: spec.name}), get: () => spec.value}),
    apiFetch: async (method, path) => {
      calls.push(path);
      if (path === '/admin/dns-policy') return {ok: true, status: 200, body: {deny: [], sinkhole: {}, forward_zones: [{zone: 'corp.example', upstream: '10.10.0.10:53'}]}};
      return {ok: false, status: 500, body: {}};
    },
  });
  vm.runInContext(source, context);
  return {context, host, calls, nodes, badges};
}

// A forwarded lookup goes through a connector of the querying device's own tenant, so the screen does not read
// the connectors of the organization it is shown in, and names no connector on a forwarding row.
for (const editable of [true, false]) test('conditional forwarding reads only the DNS policy and names no connector, editable=' + editable, async () => {
  for (const lang of ['en', 'ja']) {
    const r = render({editable, lang});
    await r.context.loadDns(r.host, {});
    assert.deepEqual(r.calls, ['/admin/dns-policy'], lang);
    assert.equal(r.badges.length, 0, lang);
    const texts = r.nodes.map(n => String(n.text || '')).join('\n');
    assert.doesNotMatch(texts, /via |no connector reaches|経由$| 経由|届くコネクターがありません/m, lang);
    assert.match(texts, lang === 'en' ? /Each tenant's lookups go through that tenant's own connectors/ : /各テナントのコネクターのうち/, lang);
  }
});
