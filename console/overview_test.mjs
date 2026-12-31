import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

const source = name => readFileSync(new URL(name, import.meta.url), 'utf8');

test('Overview drilldowns use registered navigation groups', () => {
  const destinations = [];
  const context = vm.createContext({renderGroup: id => destinations.push(id)});
  vm.runInContext(source('./overview.js'), context);
  context.ovGoto('devices');
  context.ovGoto('connectors');
  assert.deepEqual(destinations, ['enrolled', 'sites']);
  const navigation = source('./app.js');
  for (const id of destinations) assert.match(navigation, new RegExp('id: "' + id + '"'));
});

function capacityFixture(body) {
  const el = (tag, attrs = {}, children = []) => {
    const node = {children: [], text: attrs.text || '',
      appendChild(child) { if (child) this.children.push(child); return child; },
      set innerHTML(value) { assert.equal(value, ''); this.children = []; this.text = ''; },
      get textContent() { return this.text + this.children.map(c => typeof c === 'string' ? c : c.textContent).join('\n'); }};
    for (const child of [children].flat(Infinity)) node.appendChild(child);
    return node;
  };
  const calls = [], host = el('div');
  const context = vm.createContext({el, bl: value => value.en, freshRender: () => () => true,
    uiState: () => {}, uiBadge: text => el('span', {text}),
    apiFetch: async (...args) => {calls.push(args); return {ok: true, body};}});
  const ui = source('./ui.js'), seats = ui.indexOf('function uiSeatsInUse(');
  vm.runInContext(ui.slice(seats, ui.indexOf('\n}\n', seats) + 3), context);
  vm.runInContext(source('./operatorhome.js'), context);
  return {host, calls, render: () => context.renderOperatorCapacity(host)};
}

test('operator capacity reads the licence API seat total and tenant usage', async () => {
  const f = capacityFixture({licensed: true, seats: 20, unallocated: 15, allocated: 5,
    tenants: [{tenant_id: 'customer', display_name: 'Customer', allocated: 5, used: 1}]});
  await f.render();
  assert.deepEqual(f.calls, [['GET', '/admin/license', undefined, 'control']]);
  assert.match(f.host.textContent, /Given out: 5/);
  assert.match(f.host.textContent, /Left: 15/);
  assert.match(f.host.textContent, /Customer\n5\n1/);
  assert.doesNotMatch(f.host.textContent, /Pool unknown|No licence/);
});

test('operator capacity says which seats are connectors', async () => {
  const f = capacityFixture({licensed: true, seats: 20, unallocated: 15, allocated: 5,
    tenants: [{tenant_id: 'customer', display_name: 'Customer', allocated: 5, used: 2, connectors: 1}]});
  await f.render();
  assert.match(f.host.textContent, /Customer\n5\n2 \(1 device, 1 connector\)/);
});

test('operator capacity keeps a missing licensed pool unknown', async () => {
  const f = capacityFixture({licensed: true, allocated: 5, tenants: []});
  await f.render();
  assert.match(f.host.textContent, /Pool unknown/);
  assert.doesNotMatch(f.host.textContent, /Left:|No licence/);
});

test('Overview treats unavailable required reads as unknown, including transport failures',()=>{
 const c=vm.createContext({});vm.runInContext(source('./overview.js'),c);
 for(const status of [0,401,403,404,500,503])assert.equal(c.ovDenied({ok:false,status,body:{}}),true);
 assert.equal(c.ovDenied({ok:true,status:200,body:null}),true);
 assert.equal(c.ovDenied({ok:true,status:200,body:{devices:[]}}),false);
 assert.equal(c.ovDenied({ok:true,status:200,body:{}},{ok:false,status:503}),true);
});

test('Overview Connector details distinguish an unreported CP tunnel from an Edge observation', () => {
  const c = vm.createContext({bl: value => value.en});
  vm.runInContext(source('./overview.js'), c);
  // The CP can establish online from a fresh heartbeat without holding a tunnel itself.
  const cp = {online: true, status: 'healthy', last_heartbeat_at: '2026-10-21T04:55:37Z'};
  assert.equal(c.ovConnectorTunnelView(cp).text, 'not reported');
  assert.equal(c.ovConnectorTunnelView(cp).tone, 'off');
  assert.equal(c.ovConnectorNetworkRoutes(cp), 'not reported');
  assert.equal(c.ovConnectorTunnelView({tunnel_connected: true}).text, 'up');
  assert.equal(c.ovConnectorTunnelView({tunnel_connected: false}).text, 'down');
  assert.equal(c.ovConnectorNetworkRoutes({reachable_routes: {cidr_count: 0, fqdn_domain_count: 0}}), '0 routes');
  assert.equal(c.ovConnectorNetworkRoutes({reachable_routes: {cidr_count: 2, fqdn_domain_count: 1}}), '3 routes');
  assert.equal(c.ovConnectorNetworkRoutes({reachable_routes: {cidr_count: 2}}), 'not reported');
});

test('an unreadable tenant inventory never falls back to an operator own-tenant list',async()=>{
 const el=(tag,props={})=>({...props,children:[],appendChild(n){this.children.push(n)}}),t=el('div'),r=el('div');let more;
 const c=vm.createContext({el,bl:x=>x.en,answeringForTheDeployment:()=>true,apiFetch:async(m,p)=>p==='/admin/tenants'?{ok:false,status:503}:{ok:true,status:200,body:{tenant_id:'operator'}}});vm.runInContext(source('./overview.js'),c);await c.ovLoadTenantsRegions(t,v=>more=v,r);assert.equal(more,'');assert.equal(t.children[0].text,'not readable here');assert.equal(r.children[0].text,'not readable here');
});

test('Overview does not call devices normal when risk reads fail', async () => {
  const context = vm.createContext({
    byDeviceIdentity: () => ({}), deviceKey: value => value,
    apiFetch: async (_, path) => {
      if (path === '/admin/enrolled-devices') return {ok:true, body:{devices:[
        {identity:'server-known', enabled:true, effective_risk:'high'},
        {identity:'unresolved', enabled:true},
      ]}};
      if (path === '/admin/device-runtime') return {ok:true, body:{devices:{'server-known':{steer_active:true}}}};
      if (path === '/admin/risk-signals' || path === '/admin/device-groups') return {ok:false, status:503};
      return {ok:true, body:{}};
    },
  });
  vm.runInContext(source('./overview.js'), context);
  const aggregate = await context.ovDeviceAggregate();
  assert.equal(aggregate.risk.high, 1);
  assert.equal(aggregate.risk.unknown, 1);
  assert.equal(aggregate.risk.none, 0);
  assert.equal(aggregate.reporting, 1);
});

test('Overview separates unavailable config sync from a verified disabled state', async () => {
  const texts = [];
  const el = (_, attrs = {}, children = []) => ({attrs, children: [children].flat(Infinity), appendChild(child) {this.children.push(child);}});
  const strip = {innerHTML:'', appendChild(node) {texts.push(node.children.at(-1));}};
  let config = {ok:false, status:503};
  const context = vm.createContext({el, document:{createTextNode: value => value}, bl: value => value.en,
    apiFetch: async (_, path) => path === '/admin/config-sync-status' ? config : {ok:false, status:503},
    fleetStripChip: () => null,
  });
  vm.runInContext(source('./overview.js'), context);
  await context.ovLoadStrip(strip, null);
  assert.ok(texts.some(value => typeof value === 'string' && value.includes('unavailable')));
  assert.ok(!texts.some(value => typeof value === 'string' && value.includes(' · off')));
  texts.length = 0;
  config = {ok:true, body:{enabled:false}};
  await context.ovLoadStrip(strip, null);
  assert.ok(texts.some(value => typeof value === 'string' && value.includes(' · off')));
});

// A device that reports but is not steering is counted as what it reported, and only a silent one as not
// reporting. A silent device whose last report said it passes traffic when the DSSE Edge is out of reach is
// counted apart, in the warning colour, under the same words as on the Devices screen.
test('Overview counts each device in the state the Devices screen shows it in', async () => {
  const now = new Date().toISOString(), old = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const observed = [
    ['steer', {posture: 'steering', reported_at: now}],
    ['stop', {posture: 'stopped', reported_at: now}],
    ['dark', {posture: 'dark', reported_at: now}],
    ['captive', {posture: 'captive_onboarding', reported_at: now}],
    ['broken', {posture: 'error', reported_at: now}],
    ['open', {posture: 'disarmed', reported_at: now}],
    ['silent-open', {posture: 'steering', fail_open_configured: true, reported_at: old}],
    ['silent-closed', {posture: 'steering', reported_at: old}],
  ];
  for (const lang of ['en', 'ja']) {
    const nodes = [];
    const el = (tag, attrs = {}, children = []) => { const n = {tag, ...attrs, children: [children].flat(Infinity), appendChild(c) { this.children.push(c); }}; nodes.push(n); return n; };
    const svg = () => ({setAttribute() {}, appendChild() {}, style: {}});
    const context = vm.createContext({el, bl: v => v[lang], document: {createTextNode: v => v, createElementNS: svg},
      apiFetch: async (_, path) => {
        if (path === '/admin/enrolled-devices') return {ok: true, body: {devices: [...observed.map(([id]) => ({identity: id, enabled: true})), {identity: 'never', enabled: true}, {identity: 'off', enabled: false}]}};
        if (path.startsWith('/admin/steer-exclusions/observed')) return {ok: true, body: {observed: observed.map(([id, o]) => ({device_identity: id, ...o}))}};
        return {ok: true, body: {}};
      }});
    vm.runInContext(source('./ui.js'), context);
    vm.runInContext(source('./devices.js'), context);
    vm.runInContext(source('./overview.js'), context);
    context.el = el;
    const d = await context.ovDeviceAggregate();
    assert.deepEqual([d.steering, d.stopped, d.dark, d.captive, d.agentError, d.failopen, d.offlineFailOpen, d.offline, d.blocked, d.unknown],
      [1, 1, 1, 1, 1, 1, 1, 2, 1, 0], lang);
    const host = {innerHTML: '', children: [], appendChild(c) { this.children.push(c); }};
    await context.ovLoadDevices(host, () => {});
    const legend = nodes.filter(n => n.class === 'ov-metric' && n.children.length === 3).map(n => n.children[1] + '=' + n.children[2].text);
    const want = lang === 'en'
      ? ['Steering=1', 'Fail-open engaged=1', 'Not reporting (set to pass traffic)=1', 'Not reporting=2', 'Blocked=1', 'Blocked (dark)=1', 'Captive onboarding=1', 'Stopped=1', 'Agent error=1']
      : ['ステアリング中=1', '素通し中=1', '報告なし（素通しの設定）=1', '報告なし=2', 'ブロック中=1', '遮断中=1', 'キャプティブポータル対応中=1', '停止中=1', 'エージェントのエラー=1'];
    assert.deepEqual(legend, want, lang);
    const silentOpen = nodes.find(n => n.class === 'ov-metric' && n.children[1] + '=1' === want[2]);
    assert.match(silentOpen.children[0].style, /var\(--warn\)/, lang);
    assert.match(silentOpen.children[2].style, /var\(--warn\)/, lang);
    assert.ok(!nodes.some(n => n.class === 'ov-note' && /self-reported|端末自身の報告/.test(String(n.text))), lang);
  }
});

// Each request for the trends has the server read the whole access log, so a page asks once and its panels share it.
test('opening the Overview asks for the access trends once', () => {
  const asked = [], given = [];
  const node = () => ({ style: {}, appendChild() {}, querySelector: () => node(), addEventListener() {}, set innerHTML(_) {} });
  const c = vm.createContext({ el: node, bl: (t) => t.en, fleetStatus: () => null, ovLoadFleetConfig() {}, ovLoadEdgesByRegion() {}, answeringForTheDeployment: () => false,
    document: { createTextNode: node }, apiFetch: async (method, path) => { asked.push(path); return { ok: false, status: 503, body: null }; } });
  vm.runInContext(source('./overview.js'), c);
  for (const name of Object.keys(c).filter((n) => /^ovLoad/.test(n))) {
    c[name] = (...args) => { if (/Tiles|Decisions|Edge$/.test(name)) given.push(args.at(-1)); };
  }
  c.renderOverviewView(node());
  assert.equal(asked.filter((p) => p.startsWith('/admin/ai-ops/access-trends?window=')).length, 1);
  assert.equal(given.length, 3);
  assert.ok(given[0] && given.every((p) => p === given[0]));
});
