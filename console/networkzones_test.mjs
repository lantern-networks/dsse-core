import test from 'node:test';import assert from 'node:assert/strict';import vm from 'node:vm';import {readFileSync} from 'node:fs';
const source=readFileSync(new URL('./networkzones.js',import.meta.url),'utf8');
const context=apiFetch=>{const c=vm.createContext({apiFetch});vm.runInContext(source,c);return c;};
test('membership includes every site and supports IDs that coincide with object properties',async()=>{
 const c=context(async(method,path)=>({ok:true,body:path==='/admin/sites'?{sites:[{site_id:'a',name:'Site A'},{site_id:'b'}]}:{networks:path.includes('/a/')?[{kind:'network',network_id:'net-1'},{kind:'network',network_id:'__proto__'},{kind:'fqdn',fqdn:'wiki.example'}]:[{kind:'network',network_id:'net-1'}]}}));
 const result=await c.nzSiteMembership();assert.deepEqual(JSON.parse(JSON.stringify(result)),{'net-1':['Site A','b'],['__proto__']:['Site A']});
});
test('HTTP failures and incomplete catalog responses never become an empty membership result',async()=>{
 for(const reply of [{ok:false,status:503},{ok:true,body:{}},{ok:true,body:{networks:{}}},{ok:true,body:{networks:[{}]}},{ok:true,body:{networks:[{kind:'network'}]}},{ok:true,body:{networks:[{kind:'fqdn'}]}}]){
  const c=context(async(method,path)=>path==='/admin/sites'?{ok:true,body:{sites:[{site_id:'a'}]}}:reply);await assert.rejects(c.nzSiteMembership());
 }
 for(const sites of [undefined,{},[{}],[{site_id:'a',name:{}}]]){const c=context(async()=>({ok:true,body:{sites}}));await assert.rejects(c.nzSiteMembership());}
 const offline=context(async()=>{throw Error('offline');});await assert.rejects(offline.nzSiteMembership());
});
test('an explicit empty or null slice is a valid empty catalog',async()=>{
 for(const sites of [[],null]){const c=context(async()=>({ok:true,body:{sites}}));assert.equal(Object.keys(await c.nzSiteMembership()).length,0);}
 for(const networks of [[],null]){const c=context(async(method,path)=>({ok:true,body:path==='/admin/sites'?{sites:[{site_id:'a'}]}:{networks}}));assert.equal(Object.keys(await c.nzSiteMembership()).length,0);}
});
test('failed membership reads show Retry before creating catalog mutation controls',async()=>{
 const states=[];const c=context(async(method,path)=>path==='/admin/vlan-objects'?{ok:true,body:{objects:[{id:'net',cidrs:['192.0.2.0/24']}]}}:path==='/admin/sites'?{ok:true,body:{sites:[{site_id:'a'}]}}:{ok:false,status:503});
 c.uiState=(host,state,message,action)=>states.push({state,message,action});c.freshRender=()=>()=>true;c.bl=v=>v.en;
 await c.renderZones({appendChild(){assert.fail('mutation UI rendered with unknown membership');}});assert.deepEqual(states.map(s=>s.state),['loading','error']);assert.equal(states[1].action.label,'Retry');assert.equal(typeof states[1].action.onClick,'function');
});
test('an obsolete failed read cannot replace the current screen',async()=>{
 const states=[];const c=context(async()=>{throw Error('old failure');});c.uiState=(host,state)=>states.push(state);c.freshRender=()=>()=>false;await c.renderZones({});assert.deepEqual(states,['loading']);
});
test('network create requires a matching acknowledgement and catalog readback',()=>{
 const c=context(async()=>({ok:true}));
 const request={id:'net-new',name:'New network',class:'server',cidrs:['192.0.2.0/24']};
 const saved={...request,tenant_id:'tenant_lab'};
 for(const response of [null,{ok:true,status:200,body:null},{ok:true,status:200,body:{}},
  {ok:true,status:200,body:{...saved,name:'Other'}},{ok:true,status:202,body:saved}]) {
  assert.equal(c.nzSavedObject(response,request),false);
 }
 assert.equal(c.nzSavedObject({ok:true,status:200,body:saved},request),true);
 for(const response of [{ok:false,status:503},{ok:true,body:{}}]) assert.throws(()=>c.nzObjectReadback(response,request,'tenant_lab'));
 for(const response of [{ok:true,body:{objects:[{}]}},{ok:true,body:{objects:[{...saved,name:'Other'}]}},
  {ok:true,body:{objects:[saved,saved]}}]) assert.equal(c.nzObjectReadback(response,request,'tenant_lab'),false);
 assert.equal(c.nzObjectReadback({ok:true,body:{objects:[saved]}},request,'tenant_lab'),true);
 // Another organization's network of the same id is another row (0.5.0 candidate re-review).
 assert.equal(c.nzObjectReadback({ok:true,body:{objects:[saved,{...saved,tenant_id:'tenant_other',name:'Theirs'}]}},request,'tenant_lab'),true);
 assert.equal(c.nzObjectReadback({ok:true,body:{objects:[{...saved,tenant_id:'tenant_other'}]}},request,'tenant_lab'),false);
});
test('network delete requires the targeted acknowledgement and absence in a valid catalog',()=>{
 const c=context(async()=>({ok:true}));
 const id='net-old', row={id,tenant_id:'tenant_a'};
 for(const response of [{ok:false,status:503},{ok:true,body:{}}]) assert.throws(()=>c.nzDeletionReadback(response,row));
 assert.equal(c.nzDeletionReadback({ok:true,body:{objects:[{}]}},row),false);
 assert.equal(c.nzDeletionReadback({ok:true,body:{objects:[{id,tenant_id:'tenant_a'}]}},row),false);
 assert.equal(c.nzDeletionReadback({ok:true,body:{objects:[{id:'net-other',tenant_id:'tenant_a'}]}},row),true);
 // Another organization's network of the same id is not the row deleted (0.5.0 candidate re-review).
 assert.equal(c.nzDeletionReadback({ok:true,body:{objects:[{id,tenant_id:'tenant_b'}]}},row),true);
 assert.equal(c.nzDeletionReadback({ok:true,body:{objects:[{id}]}},{id}),false);
});

// 0.5.0 candidate re-review: from the whole deployment, the list says whose each network is, offers Delete only for the
// deployment's own rows and the operator's own organization's (a customer's is deleted with that customer entered),
// names the row's organization to the server, and the deletion is confirmed by organization and id — another
// organization's network of the same id remaining is not a failure.
function wholeDeploymentScreen({whole, rows, sites = []}) {
  const calls = [];
  let confirmButton = null;
  const node = (tag, props = {}, children = []) => ({tag, props, children: Array.isArray(children) ? children : [children], style: {},
    appendChild(child) { this.children.push(child); }});
  let listed = rows.slice();
  const c = vm.createContext({
    idpSession: {permissions: ['admin.vlan.write'], tenant_id: 'tenant_op', is_operator_tenant: true},
    operateTenant: whole ? null : 'tenant_b',
    answeringForTheDeployment: () => whole,
    el: (tag, props, children) => { const n = node(tag, props, children); if (tag === 'button' && props && props.text === 'Delete' && props.onClick === undefined) confirmButton = n; return n; },
    bl: value => value.en, baseForPlane: () => 'https://admin.example.test', uiToast() {}, uiState() {}, freshRender: () => () => true,
    emptyBox: () => node('div'), uiModal: () => ({close() {}}),
    apiFetch: async (method, path, body, plane, signal, tenant) => {
      calls.push({method, path, tenant});
      if (method === 'DELETE') {
        const q = new URL('https://x' + path).searchParams;
        const id = decodeURIComponent(path.split('/')[3].split('?')[0]);
        const owner = whole ? q.get('tenant_id') : 'tenant_b';
        listed = listed.filter(r => !(r.id === id && (r.tenant_id || '') === owner));
        return {ok: true, status: 200, body: {deleted: id}};
      }
      if (path === '/admin/vlan-objects') return {ok: true, status: 200, body: {objects: listed}};
      if (path === '/admin/tenants') return {ok: true, status: 200, body: {tenants: [{tenant_id: 'tenant_op', display_name: 'Operator Co'}, {tenant_id: 'tenant_b', display_name: 'Northwind'}]}};
      if (path === '/admin/sites') return {ok: true, status: 200, body: {sites}};
      return {ok: true, status: 200, body: {networks: []}};
    },
  });
  vm.runInContext(source, c);
  return {c, calls, confirm: () => confirmButton, listed: () => listed};
}

function textsOf(item, tag, out = []) {
  if (Array.isArray(item)) { item.forEach(i => textsOf(i, tag, out)); return out; }
  if (!item || typeof item !== 'object') return out;
  if (item.tag === tag && item.props && typeof item.props.text === 'string') out.push(item.props.text);
  (item.children || []).forEach(ch => textsOf(ch, tag, out));
  return out;
}

test('the whole deployment\'s list says whose each network is and deletes only its own rows', async () => {
  const rows = [{id: 'office', name: 'Office', tenant_id: 'tenant_b', cidrs: ['10.2.0.0/24']},
    {id: 'office', name: 'Office', tenant_id: 'tenant_op', cidrs: ['10.1.0.0/24']},
    {id: 'office', name: 'Office', cidrs: ['10.9.0.0/24']}];
  const {c} = wholeDeploymentScreen({whole: true, rows});
  const section = {children: [], appendChild(x) { this.children.push(x); }, innerHTML: ''};
  await c.renderZones(section);
  const cells = textsOf(section, 'td');
  assert.ok(cells.includes('Northwind') && cells.includes('Operator Co') && cells.includes('Whole deployment'), 'the organization of each row is shown: ' + cells.join(' | '));
  assert.ok(textsOf(section, 'th').includes('Organization'));
  const deletes = textsOf(section, 'button').filter(t => t === 'Delete');
  assert.equal(deletes.length, 2, 'Delete is offered for the deployment\'s own row and the operator\'s own, not the customer\'s');
});

test('deleting from the whole deployment names the row\'s organization and is confirmed by organization and id', async () => {
  for (const [row, want] of [[{id: 'office', name: 'Office', tenant_id: 'tenant_op'}, 'tenant_op'], [{id: 'office', name: 'Office'}, '']]) {
    const rows = [row, {id: 'office', name: 'Office', tenant_id: 'tenant_b'}];
    const screen = wholeDeploymentScreen({whole: true, rows});
    let toast = false, notice = null;
    screen.c.uiToast = () => { toast = true; };
    screen.c.renderZones = async () => {};
    await screen.c.nzDeleteNetwork(row, {__renderSeq: 1}, 'label');
    await screen.confirm().onclick();
    const del = screen.calls.find(x => x.method === 'DELETE');
    assert.ok(del, 'no deletion was sent');
    assert.equal(new URL('https://x' + del.path).searchParams.get('tenant_id'), want);
    assert.equal(del.tenant, undefined, 'no organization is entered for the request');
    assert.ok(screen.listed().some(r => r.tenant_id === 'tenant_b'), 'the customer\'s network of the same id stayed');
    assert.ok(toast, 'the deletion was not confirmed although the other organization\'s row is another row');
  }
});

test('inside an organization the deletion names none and is that organization\'s', async () => {
  const row = {id: 'office', name: 'Office', tenant_id: 'tenant_b'};
  const screen = wholeDeploymentScreen({whole: false, rows: [row, {id: 'office', name: 'Office'}]});
  screen.c.renderZones = async () => {};
  await screen.c.nzDeleteNetwork(row, {__renderSeq: 1}, '');
  await screen.confirm().onclick();
  const del = screen.calls.find(x => x.method === 'DELETE');
  assert.equal(del.path, '/admin/vlan-objects/office');
});

// 0.5.0 integration walk: from the whole deployment, a customer's network showed "—" under "Used by sites" while the
// customer's site HQ used it, and a deployment network used only by a customer's site would have read "not used" to the
// person who can delete it. The whole deployment's list reads every organization's sites and resolves each binding by
// the product's rule (the organization's own network of that id, else the deployment's); an organization whose sites
// cannot be read leaves the rows it could bind to unknown, never "not used".
function wholeListAcrossOrganizations({rows, sitesByTenant, failing = []}) {
  const node = (tag, props = {}, children = []) => ({tag, props, children: Array.isArray(children) ? children : [children], style: {},
    appendChild(child) { this.children.push(child); }});
  const bindings = {};
  Object.entries(sitesByTenant).forEach(([t, sites]) => sites.forEach(s => { bindings[t + '/' + s.site_id] = s.networks; }));
  const c = vm.createContext({
    idpSession: {permissions: ['admin.vlan.write'], tenant_id: 'tenant_op', is_operator_tenant: true},
    operateTenant: null, answeringForTheDeployment: () => true,
    el: (tag, props, children) => node(tag, props, children),
    bl: value => value.en, baseForPlane: () => 'https://admin.example.test', uiToast() {}, uiState() {}, freshRender: () => () => true,
    emptyBox: () => node('div'), uiModal: () => ({close() {}}),
    apiFetch: async (method, path, body, plane, signal, tenant) => {
      if (path === '/admin/vlan-objects') return {ok: true, status: 200, body: {objects: rows}};
      if (path === '/admin/tenants') return {ok: true, status: 200, body: {tenants: [{tenant_id: 'tenant_op', display_name: 'Operator Co'}, {tenant_id: 'tenant_b', display_name: 'Northwind'}]}};
      if (failing.includes(tenant)) return {ok: false, status: 503, body: {error: 'unavailable'}};
      if (path === '/admin/sites') return {ok: true, status: 200, body: {sites: (sitesByTenant[tenant] || []).map(s => ({site_id: s.site_id, name: s.name}))}};
      const sid = decodeURIComponent(path.split('/')[3]);
      return {ok: true, status: 200, body: {networks: (bindings[tenant + '/' + sid] || []).map(id => ({kind: 'network', network_id: id}))}};
    },
  });
  vm.runInContext(source, c);
  return c;
}

function allTexts(item, out = []) {
  if (Array.isArray(item)) { item.forEach(i => allTexts(i, out)); return out; }
  if (!item || typeof item !== 'object') return out;
  if (item.props && typeof item.props.text === 'string') out.push(item.props.text);
  (item.children || []).forEach(ch => allTexts(ch, out));
  return out;
}

function rowsOf(item, out = []) {
  if (Array.isArray(item)) { item.forEach(i => rowsOf(i, out)); return out; }
  if (!item || typeof item !== 'object') return out;
  if (item.tag === 'tr' && (item.children || []).some(ch => ch && ch.tag === 'td')) out.push(allTexts(item));
  (item.children || []).forEach(ch => rowsOf(ch, out));
  return out;
}

const acrossRows = [
  {id: 'hq-servers', name: 'HQ servers', tenant_id: 'tenant_b', cidrs: ['10.55.1.30/32']},
  {id: 'shared', name: 'Shared', cidrs: ['10.9.0.0/24']},
  {id: 'idle', name: 'Idle', cidrs: ['10.8.0.0/24']},
  {id: 'ops', name: 'Ops', tenant_id: 'tenant_op', cidrs: ['10.1.0.0/24']},
];

test('from the whole deployment, a customer\'s network names the customer\'s sites, and a deployment network the sites of whoever uses it', async () => {
  const c = wholeListAcrossOrganizations({rows: acrossRows, sitesByTenant: {
    tenant_b: [{site_id: 'hq', name: 'HQ', networks: ['hq-servers', 'shared']}],
    tenant_op: [{site_id: 'lab', name: 'Lab', networks: ['ops']}],
  }});
  const section = {children: [], appendChild(x) { this.children.push(x); }, innerHTML: ''};
  await c.renderZones(section);
  const byName = Object.fromEntries(rowsOf(section).map(r => [r[0], r]));
  assert.ok(byName['HQ servers'].includes('HQ'), 'the customer\'s network shows the customer\'s site: ' + byName['HQ servers'].join(' | '));
  assert.ok(byName['Shared'].includes('HQ (Northwind)'), 'a deployment network used by a customer\'s site is in use, and says whose: ' + byName['Shared'].join(' | '));
  assert.ok(!byName['Shared'].includes('— not used'));
  assert.ok(byName['Ops'].includes('Lab'));
  assert.ok(byName['Idle'].includes('— not used'), 'a network nobody binds is still called unused');
});

test('from the whole deployment, an organization whose sites cannot be read leaves what it could use unknown, never unused', async () => {
  const c = wholeListAcrossOrganizations({rows: acrossRows, failing: ['tenant_b'], sitesByTenant: {
    tenant_op: [{site_id: 'lab', name: 'Lab', networks: ['ops']}],
  }});
  const section = {children: [], appendChild(x) { this.children.push(x); }, innerHTML: ''};
  await c.renderZones(section);
  const byName = Object.fromEntries(rowsOf(section).map(r => [r[0], r]));
  for (const n of ['HQ servers', 'Shared', 'Idle']) {
    assert.ok(byName[n].includes('—') && !byName[n].includes('— not used'), n + ' is unknown, not unused: ' + byName[n].join(' | '));
  }
  assert.ok(byName['Ops'].includes('Lab'), 'the organization that could be read still answers for its own row');
});

// The operator's own organization is listed with its id as its display name; the column read "tenant_default"
// (0.5.2 walk, 2026-12-11). A name that is only the id is no name.
test('an organization whose name is only its id is named by whose it is', async () => {
  const {c} = wholeDeploymentScreen({whole: true, rows: []});
  const ctx = {whole: true, own: 'tenant_default'};
  const names = Object.assign(Object.create(null), {tenant_default: 'tenant_default', tenant_b: 'Northwind', tenant_c: 'tenant_c'});
  assert.equal(c.nzOwnerLabel({id: 'n', tenant_id: 'tenant_default'}, ctx, names), 'Your organization');
  assert.equal(c.nzOwnerLabel({id: 'n', tenant_id: 'tenant_b'}, ctx, names), 'Northwind');
  assert.equal(c.nzOwnerLabel({id: 'n', tenant_id: 'tenant_c'}, ctx, names), 'Another organization');
});
