import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';
const source=readFileSync(new URL('./organizations.js',import.meta.url),'utf8'),id='tenant_gone';
// A small stand-in for the DOM: enough for el/uiBadge/uiModal/uiField to build trees the tests can read.
function node(tag,attrs={},children=[]){const n={tag,attrs:Object.assign({},attrs),children:[],innerHTML:'',disabled:false,listeners:{},
 appendChild(c){if(c)this.children.push(c);return c},addEventListener(k,f){(this.listeners[k]=this.listeners[k]||[]).push(f)},
 querySelector(sel){return find(this,x=>sel==='input'?x.tag==='input':false)}};
 Object.defineProperty(n,'innerHTML',{get(){return ''},set(){n.children.length=0}});
 if(attrs.text!==undefined)n.text=attrs.text;if(attrs.onClick)n.listeners.click=[attrs.onClick];
 for(const c of [].concat(children))if(c)n.children.push(c);return n}
function find(n,pred){if(pred(n))return n;for(const c of n.children||[]){const f=find(c,pred);if(f)return f}return null}
function texts(n){return [n.text||''].concat((n.children||[]).flatMap(texts)).join(' ')}
function fixture(){
 const calls=[],toasts=[],modals=[],host={isConnected:true},context=vm.createContext({idpSession:{tenant_id:'operator',principal_id:'admin'},answeringForTheDeployment:()=>true,bl:x=>x.en,
  uiConfirm:async()=>true,uiToast:(message,kind)=>toasts.push({message,kind}),window:{dsseFormatTime:x=>'T('+x+')'},
  el:node,uiBadge:(text,kind)=>node('badge',{text,kind}),freshRender:()=>()=>true,
  uiField:spec=>{const input=node('input');const f=node('field',{},[node('label',{text:spec.label}),input]);return{el:f,focus(){}}},
  uiModal:opts=>{const m={opts,closed:false,close(){if(m.closed)return;m.closed=true;if(opts.onClose)opts.onClose()}};modals.push(m);return m}});
 vm.runInContext(source,context);const notices=context.renderOrgErasureNotices;context.renderOrgList=()=>{};context.renderOrgErasureNotices=()=>{};context.renderDeletedOrgs=()=>{};
 const healthy=(method)=>({ok:true,body:method==='DELETE'?{tenant_id:id,deleted:true}:{tenant_id:id,complete:true,remaining:{tenant_id:id,total:0},failures:[]}});
 context.apiFetch=async(...args)=>{calls.push(args);return healthy(args[0])};
 const deleted={tenant_id:id,display_name:'Gone Corp',incarnation:'the-deleted-one',deleted_at:'2026-12-10T00:00:00Z',erasure_ordered:false};
 return{context,calls,toasts,modals,host,healthy,notices,deleted,
  send:()=>context.removeOrg({tenant_id:id,display_name:'Gone Corp',incarnation:'the-listed-one'},host),
  erase:()=>{context.confirmOrgErasure=async()=>true;return context.eraseDeletedOrg(deleted,host)},
  state:()=>vm.runInContext('_orgErasures.get("tenant_gone")',context),respond:fn=>{context.apiFetch=async(...args)=>{calls.push(args);return fn(...args)}}};
}

test('deleting a tenant deletes it and erases nothing',async()=>{const f=fixture();await f.send();assert.deepEqual(f.calls.map(c=>[c[0],c[1],c[3]]),[['DELETE','/admin/tenants/'+id+'?incarnation=the-listed-one','control']]);assert.equal(f.toasts[0].kind,'ok');assert.match(f.toasts[0].message,/Deleted “Gone Corp”/);assert.equal(f.toasts[0].message.includes(id),false)});
test('the delete confirmation says the records remain and how to erase them',async()=>{const f=fixture();let asked;f.context.uiConfirm=async o=>{asked=o;return true};await f.send();assert.match(asked.body,/records .* remain/);assert.match(asked.body,/Deleted tenants/);assert.equal(asked.body.includes(id),false)});
test('invalid deletion acknowledgement is reported, and nothing else is sent',async()=>{const f=fixture();f.respond(()=>({ok:true,body:{deleted:true,tenant_id:'foreign'}}));await f.send();assert.equal(f.calls.length,1);assert.equal(f.toasts[0].kind,'err')});
test('duplicate clicks while a deletion is pending send one DELETE',async()=>{const f=fixture();let release;f.respond(method=>new Promise(resolve=>{release=()=>resolve(f.healthy(method))}));const operation=f.send();await new Promise(r=>setImmediate(r));await f.send();assert.equal(f.calls.length,1);release();await operation;assert.equal(f.calls.length,1)});
for(const kind of ['detached','tenant_context','principal_changed'])test('a stale delete response says nothing: '+kind,async()=>{const f=fixture();let release;f.respond(method=>new Promise(resolve=>{release=()=>resolve(f.healthy(method))}));const operation=f.send();await new Promise(r=>setImmediate(r));if(kind==='detached')f.host.isConnected=false;if(kind==='tenant_context')f.context.answeringForTheDeployment=()=>false;if(kind==='principal_changed')f.context.idpSession.principal_id='different';release();await operation;assert.equal(f.calls.length,1);assert.equal(f.toasts.length,0)});

test('erasing a deleted tenant names it, names the lifetime deleted, and goes to the control plane',async()=>{const f=fixture();await f.erase();assert.deepEqual(f.calls.map(c=>[c[0],c[1],c[3]]),[['POST','/admin/tenants/'+id+'/purge','control']]);assert.equal(f.calls[0][2].confirm_tenant_id,id);assert.equal(f.calls[0][2].incarnation,'the-deleted-one');assert.equal(f.state(),undefined);assert.equal(f.toasts[0].kind,'ok');assert.match(f.toasts[0].message,/Erasure started for “Gone Corp”/);assert.equal(f.toasts[0].message.includes(id),false)});
test('erasure is not started when the confirmation is declined',async()=>{const f=fixture();f.context.confirmOrgErasure=async()=>false;await f.context.eraseDeletedOrg(f.deleted,f.host);assert.equal(f.calls.length,0)});
for(const [name,alter]of [
 ['incomplete',b=>{b.complete=false}],['remaining',b=>{b.remaining.total=1}],['failures',b=>{b.failures=['unavailable']}],['missing_complete',b=>{delete b.complete}],['foreign_tenant',b=>{b.tenant_id='foreign'}],['foreign_footprint',b=>{b.remaining.tenant_id='foreign'}],['invalid_count',b=>{b.remaining.total='0'}],['invalid_failures',b=>{b.failures={}}],
])test('unconfirmed erasure remains retryable: '+name,async()=>{const f=fixture();f.respond(method=>{const r=f.healthy(method);alter(r.body);return r});await f.erase();assert.ok(f.state());assert.equal(f.state().busy,false);assert.match(f.state().message.en,/not confirmed/);assert.equal(f.toasts.filter(t=>t.kind==='ok').length,0);f.respond(f.healthy);await f.context.eraseOrgRecords(id,f.host,f.state());assert.deepEqual(f.calls.map(c=>c[0]),['POST','POST']);assert.equal(f.state(),undefined)});
test('a network failure during erasure does not show the backend error',async()=>{const f=fixture();f.respond(()=>{throw Error('private backend secret')});await f.erase();assert.equal(f.state().message.en.includes('secret'),false);f.respond(f.healthy);await f.context.eraseOrgRecords(id,f.host,f.state());assert.equal(f.state(),undefined)});
test('a legal hold is named as the reason',async()=>{const f=fixture();f.respond(()=>({ok:false,status:409,body:{error:'organization "tenant_gone" is under a legal hold, so its data must be preserved'}}));await f.erase();assert.match(f.state().message.en,/legal hold/);assert.equal(f.state().message.en.includes(id),false)});
test('duplicate erase clicks while one is running send one POST',async()=>{const f=fixture();let release;f.respond(method=>new Promise(resolve=>{release=()=>resolve(f.healthy(method))}));const first=f.erase();await new Promise(r=>setImmediate(r));await f.erase();assert.equal(f.calls.length,1);release();await first;assert.equal(f.calls.length,1)});

test('a persistent failure notice is translated again when the display language changes',async()=>{
 const f=fixture();f.respond(()=>({ok:false}));await f.erase();const box=node('box');f.host.__orgErasureNotices=box;
 f.context.bl=x=>x.ja;f.notices(f.host);const text=texts(box);assert.match(text,/消去できたかどうか確かめられませんでした/);assert.equal(text.includes('not confirmed'),false);assert.match(text,/Gone Corp/);assert.equal(text.includes(id),false);
});
test('manifest removal and unconfirmed artifact cleanup are explained without exposing backend errors',async()=>{
 const f=fixture();f.respond(()=>{const r=f.healthy('POST');r.body.complete=false;r.body.failures=['private shelf path'];r.body.artifact_cleanup={manifests:'absence_confirmed',local:'absence_confirmed',shared:'unconfirmed'};return r});
 await f.erase();assert.match(f.state().message.en,/Release manifests were removed/);assert.match(f.state().message.en,/installer file cleanup is not confirmed/);assert.equal(f.state().message.en.includes('private shelf'),false);
});

// The deleted tenants' records, and the fleet's answer about them.
async function progress(f,d,answer){f.respond(()=>answer);const cell=node('td'),action=node('td');await f.context.fillErasureProgress(cell,action,d,f.host);return{cell:texts(cell),action:texts(action),calls:f.calls}}
test('records not yet ordered erased are "still held", with the erase button',async()=>{const f=fixture();const r=await progress(f,f.deleted,null);assert.match(r.cell,/Still held/);assert.match(r.action,/Erase records/);assert.equal(r.calls.length,0)});
test('an erasure is "erased" only when every answering server is clean',async()=>{const f=fixture();const d=Object.assign({},f.deleted,{erasure_ordered:true});
 let r=await progress(f,d,{ok:true,body:{complete:true,nodes:[{clean:true,remaining:0},{clean:true,remaining:0},{clean:true,remaining:0}]}});assert.match(r.cell,/Erased/);assert.match(r.cell,/all 3/);assert.equal(r.action.trim(),'');
 assert.deepEqual(r.calls[0].slice(0,4),['GET','/admin/fleet/tenant-erasure/'+id,undefined,'control']);
 r=await progress(f,d,{ok:true,body:{complete:false,nodes:[{clean:true,remaining:0},{clean:false,remaining:4,stale:true},{clean:true,remaining:0}]}});assert.match(r.cell,/Erasing/);assert.match(r.cell,/2 of 3/);assert.match(r.cell,/1 not answering/);assert.match(r.action,/Erase again/);
 r=await progress(f,d,{ok:true,body:{complete:false,nodes:[]}});assert.match(r.cell,/Waiting for the servers/);
 r=await progress(f,d,{ok:true,body:{complete:true,nodes:[]}});assert.equal(/Erased/.test(r.cell),false);
 r=await progress(f,d,{ok:false,status:503});assert.match(r.cell,/Unknown/);
});
test('an unnamed deleted tenant is not shown by its id',()=>{const f=fixture();assert.equal(f.context.orgName({tenant_id:id,display_name:id}),'Unnamed tenant');assert.equal(f.context.orgName({tenant_id:id}),'Unnamed tenant');assert.equal(f.context.orgName({tenant_id:id,display_name:'Gone Corp'}),'Gone Corp')});
test('the erasure stays disabled until the tenant name is typed',async()=>{const f=fixture();const answer=f.context.confirmOrgErasure(f.deleted);const m=f.modals[0];
 const go=m.opts.footer[1];const input=find({children:m.opts.body},x=>x.tag==='input');assert.equal(go.disabled,true);
 input.value='Gone';input.listeners.input[0]();assert.equal(go.disabled,true);input.value='Gone Corp';input.listeners.input[0]();assert.equal(go.disabled,false);
 go.listeners.click[0]();assert.equal(await answer,true)});
test('closing the erasure dialog any other way answers no',async()=>{const f=fixture();const answer=f.context.confirmOrgErasure(f.deleted);f.modals[0].close();assert.equal(await answer,false)});
// The server erases a deleted tenant's name with the erasure order; the row says so, and a retry asks no name.
test('a tenant whose erasure was ordered is shown as having its name erased, and a retry asks no name',async()=>{const f=fixture();
 assert.equal(f.context.orgName({tenant_id:id,display_name:'',erasure_ordered:true}),'(name erased)');
 let typed=0,asked=0;f.context.confirmOrgErasure=async()=>{typed++;return true};f.context.uiConfirm=async()=>{asked++;return true};
 await f.context.eraseDeletedOrg(Object.assign({},f.deleted,{display_name:'',erasure_ordered:true}),f.host);
 assert.equal(typed,0);assert.equal(asked,1);assert.equal(f.calls[0][1],'/admin/tenants/'+id+'/purge');assert.equal(f.toasts[0].message.includes(id),false)});
