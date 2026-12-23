// Agent Releases says what the server and the devices actually do: a refusal reads as a refusal, the read-only
// roles see no button the server refuses, the window summary includes the devices' own defaults, a saved
// rollout order can be removed, a halt can be lifted, and a package's name does not move the target.
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

const source=readFileSync(new URL('./agentreleases.js',import.meta.url),'utf8');
const allNodes=root=>[root,...(root.children||[]).filter(x=>x&&typeof x==='object').flatMap(allNodes)];
function fixture(lang='en'){
 const nodes=[],fields={},toasts=[],requests=[];
 const el=(tag,props={},children=[])=>{const n={tag,...props,isConnected:true,children:Array.isArray(children)?children:[children],handlers:{},appendChild(x){this.children.push(x)},remove(){this.isConnected=false},setAttribute(k,v){this[k]=v},focus(){},addEventListener(k,f){this.handlers[k]=f},querySelectorAll(selector){const tags=selector.split(',');return allNodes(this).filter(n=>tags.includes(n.tag))}};Object.defineProperty(n,'innerHTML',{set(){this.children=[]}});nodes.push(n);return n};
 const c=vm.createContext({el,bl:x=>x[lang],uiField:opts=>{const f={el:el(opts.type==='select'?'select':'input'),value:opts.value,hint:opts.hint,get(){return this.value},set(v){this.value=v},validate(){return Boolean(this.value)},setError(error){this.error=error},focus(){}};fields[opts.name]=f;return f},
  uiToast:(...a)=>toasts.push(a),apiFetch:async(...a)=>{requests.push(a);return{ok:false,status:500}},
  document:{body:el('body'),createTextNode:s=>s,addEventListener(){},removeEventListener(){}},MutationObserver:class{observe(){}disconnect(){}}});
 vm.runInContext(readFileSync(new URL('./sites.js',import.meta.url),'utf8'),c);
 c.baseForPlane=()=>'/control';
 vm.runInContext(source,c);
 return{c,nodes,fields,toasts,requests};
}
const planResponse=p=>({ok:true,status:200,body:{schema_version:'admin_agent_rollout.v1',tenant_id:'own',plan:p}});
const basePlan=(extra={})=>({desired_version:'',release_channel:'',frozen:false,intent:'',reason:'',updated_at:'',...extra});
function releaseEnvelope(version,platform='windows',arch='amd64'){
 const m={schema:'1',version,platform,arch,channel:'stable',delivery:'dsse',artifact_kind:platform==='windows'?'msi':'pkg',artifact_url:'https://example.test/agent',artifact_sha256:'a'.repeat(64),artifact_size:32,released_at:'2026-09-18T00:00:00Z',not_after:'2026-10-18T00:00:00Z'};
 return {type:'dsse_agent_update_manifest.v1',version:'1',signing_key_id:'test',created_at:m.released_at,payload_b64:Buffer.from(JSON.stringify(m)).toString('base64'),payload_sha256:'b'.repeat(64),signature:'synthetic'};
}
function listFixture({permissions=['*'],operator=false,plan=basePlan()}={}){
 const f=fixture();
 Object.assign(f.c,{window:{},idpSession:{auth_method:'admin_session',permissions},operateTenant:'',answeringForTheDeployment:()=>false,signedInAsOperator:()=>operator,
  connectorProgramsLoader:()=>()=>{},uiBadge:text=>({text}),uiWhen:x=>x,atob:s=>Buffer.from(s,'base64').toString(),
  uiState:(host,type,text)=>{host.innerHTML='';host.state={type,text}},freshRender:host=>{const n=host.seq=(host.seq||0)+1;return()=>host.seq===n},
  apiFetch:async(method,path)=>{f.requests.push([method,path]);const p=path.replace(/\?.*$/,'');
   if(p==='/admin/agent-rollout')return planResponse(plan);
   if(p==='/admin/agent-updates')return{ok:true,status:200,body:{schema_version:'admin_agent_updates.v1',request_tenant_id:'own',tenant_id:'own',envelopes:{},pending:{}}};
   if(p==='/admin/enrolled-devices')return{ok:true,status:200,body:{schema_version:'admin_enrolled_inventory.v1',tenant_id:'own',devices:[]}};
   return{ok:true,status:200,body:{schema_version:'admin_agent_update_sign_floor.v1',tenant_id:'own',floors:{},signing_public_key:'no'}}}});
 const host={isConnected:true,children:[],appendChild(n){this.children.push(n)}};Object.defineProperty(host,'innerHTML',{set(){this.children=[]}});
 return{...f,host};
}

test('a package name that does not say the architecture keeps the target chosen for that system',()=>{
 const {c}=fixture(),key=t=>t?t.platform+'/'+t.arch:null;
 assert.equal(key(c.arGuessTarget('DsseAgent-0.5.2-windows-arm64.msi',{platform:'windows',arch:'amd64'})),'windows/arm64');
 assert.equal(key(c.arGuessTarget('DsseAgent-0.5.2-windows-x64.msi',{platform:'windows',arch:'arm64'})),'windows/amd64');
 assert.equal(key(c.arGuessTarget('DsseAgent-0.5.2.msi',{platform:'windows',arch:'arm64'})),null);
 assert.equal(key(c.arGuessTarget('DsseAgent-0.5.2.msi',{platform:'darwin',arch:'arm64'})),'windows/amd64');
 assert.equal(key(c.arGuessTarget('LanternDsseAgent-0.5.2-20261212.pkg',{platform:'darwin',arch:'amd64'})),null);
 assert.equal(key(c.arGuessTarget('LanternDsseAgent-0.5.2-20261212.pkg',{platform:'windows',arch:'arm64'})),'darwin/arm64');
 assert.equal(key(c.arGuessTarget('LanternDsseAgent-0.5.2-x86_64.pkg',{platform:'darwin',arch:'arm64'})),'darwin/amd64');
 assert.equal(key(c.arGuessTarget('notes.txt',{platform:'darwin',arch:'arm64'})),null);
});

test('a refused change says it was refused and why, in both languages; an unanswered one stays uncertain',async()=>{
 for(const lang of ['en','ja'])for(const [response,want,unwanted] of [
  [{ok:false,status:403,body:{error:'admin permission admin.agents.write is required'}},lang==='en'?/^Not saved: Your role does not allow this/:/^保存できませんでした。この操作をする権限がありません。$/,/may already|可能性があります/],
  [{ok:false,status:409,body:{error:'the organization changed; reload before continuing'}},lang==='en'?/Reload and try again/:/再読み込みしてから、もう一度試してください。$/,/may already|可能性があります/],
  [{ok:false,status:500,body:{error:'disk full'}},lang==='en'?/may already be saved/:/すでに保存されている可能性があります/,/Not saved|保存できませんでした/],
 ]){
  const f=fixture(lang);f.c.renderAgentReleaseList=()=>{};f.c.apiFetch=async()=>response;
  f.c.arRolloutDialog({host:{isConnected:true},context:{tenant:'own',current:()=>true},title:'Edit',body:[],request:()=>({intent:'follow'})});
  const submit=f.nodes.find(n=>n.text===(lang==='en'?'Save':'保存')),notice=f.nodes.find(n=>n.role==='status');
  await submit.handlers.click();
  assert.match(notice.textContent,want);assert.doesNotMatch(notice.textContent,unwanted);
  if(lang==='ja')assert.doesNotMatch(notice.textContent,/admin\.agents|HTTP|organization/);
 }
});

test('a refused downgrade is said as one, not as a change made after the screen was loaded',()=>{
 const {c}=fixture('ja');
 const downgrade=c.arRefusal({status:409,body:{error:'this control plane has already signed 0.5.2 for darwin/arm64 and will not sign the older 0.5.1: a downgrade ...'}});
 assert.equal(downgrade.ja,'この種類の端末には、より新しいバージョンをすでに公開しているため、古いバージョンには署名しません。');
 assert.equal(c.arRefusal({status:401,body:{}}).ja,'サインインの有効期限が切れています。もう一度サインインしてください。');
 // Shown after 「…できませんでした。」, a refusal with no reason of its own adds nothing.
 assert.equal(c.arRefusal({status:418,body:{}}).ja,'');
});

test('a release file signed elsewhere and older than the floor is refused as publishing, not as signing',()=>{
 const said='this control plane has already published 0.5.2 for darwin/arm64 and will not publish the older 0.5.1: a downgrade ...';
 const ja=fixture('ja').c.arRefusal({status:409,body:{error:said}}),en=fixture('en').c.arRefusal({status:409,body:{error:said}});
 assert.equal(ja.ja,'この種類の端末には、より新しいバージョンをすでに公開しているため、古いバージョンは公開しません。');
 assert.match(en.en,/^A newer version is already published for these devices, and this server does not publish an older one\./);
 // A floor that cannot be compared is said the same way at the door that does not sign.
 assert.equal(fixture('ja').c.arRefusal({status:409,body:{error:'this control plane will not publish 0.5.0 for windows/amd64: the signing floor for that target is "x"'}}).ja,
  'この種類の端末には、より新しいバージョンをすでに公開しているため、古いバージョンは公開しません。');
});

test('the read-only roles see the rollout settings without a Change button; a writer sees all three',async()=>{
 for(const [permissions,want] of [[['admin.agents.read'],0],[['admin.agents.read','admin.agents.write'],3],[['*'],3]]){
  const f=listFixture({permissions});await f.c.renderAgentReleaseList(f.host);
  assert.equal(allNodes(f.host).filter(n=>n.text==='Change').length,want,permissions.join());
  assert.ok(allNodes(f.host).some(n=>n.text==='When updates may install'));
 }
});

test('publishing is offered only to an operator who holds the publishing permission',()=>{
 for(const [operator,permissions,want] of [[true,['*'],1],[true,['admin.agents.read'],0],[false,['*'],0]]){
  const f=listFixture({permissions,operator});f.c.renderAgentReleaseList=()=>{};const content={children:[],appendChild(n){this.children.push(n)}};Object.defineProperty(content,'innerHTML',{set(){this.children=[]}});
  f.c.renderAgentReleasesView(content);
  assert.equal(allNodes(content).filter(n=>n.text==='+ Publish a version').length,want,operator+' '+permissions.join());
 }
});

test('the window summary states what devices do, their own defaults included',()=>{
 const {c}=fixture();
 assert.equal(c.arWindowSummary(null),'device defaults: 02:00–04:00 device local time · on mains power · nobody using it · a Mac idle 10 min · installed within 14 days regardless');
 const open=c.arWindowSummary({local_start:'00:00',local_end:'23:59',require_ac_power:false,require_unattended:false,require_idle_minutes:0,deadline_days:0});
 assert.equal(open,'any time of day · on mains power · nobody using it · a Mac idle 10 min · installed within 14 days regardless');
 assert.match(c.arWindowSummary({local_start:'01:00',local_end:'05:00',require_idle_minutes:5,deadline_days:7}),/idle 10 min on a Mac, 5 min on Windows · installed within 7 days/);
 assert.match(c.arWindowSummary({local_start:'01:00',local_end:'05:00',require_idle_minutes:30,deadline_days:0}),/· idle 30 min · installed within 14 days/);
 const ja=fixture('ja').c;
 assert.equal(ja.arWindowSummary(null),'端末の既定：端末の現地時刻で 02:00〜04:00、電源に接続中、誰も使っていない、Mac は10分間操作なし、14日以内には必ず更新');
});

test('an unset window opens on the device defaults, so saving it unchanged changes no device',async()=>{
 const f=fixture();f.c.renderAgentReleaseList=()=>{};let sent;f.c.apiFetch=async(m,p,body)=>{sent=body;return{ok:false,status:500}};
 f.c.openAgentWindowForm({isConnected:true},null,{tenant:'own',current:()=>true});
 assert.deepEqual([f.fields.start.value,f.fields.end.value],['02:00','04:00']);
 await f.nodes.find(n=>n.text==='Save').handlers.click();
 assert.deepEqual(JSON.parse(JSON.stringify(sent.window)),{local_start:'02:00',local_end:'04:00',require_idle_minutes:0,require_unattended:true,require_ac_power:true,deadline_days:0});
 const texts=f.nodes.map(n=>String(n.text||'')).concat(Object.values(f.fields).map(x=>String(x.hint||''))).join(' ');
 assert.doesNotMatch(texts,/STRICTER|0 means no deadline|0 means do not wait/);
 assert.match(f.fields.deadline.hint,/0 keeps the device default of 14 days/);assert.match(f.fields.idle.hint,/When a device cannot tell how long it has been unused, it updates once the deadline has passed/);
 assert.match(texts,/replace the device's own/);
});

// Mains power and nobody using the device are always required, so the form offers no box to untick and every
// save states both; a saved window that carried false is saved back as true.
test('the window form has no power or attendance boxes and always requires both',async()=>{
 for(const lang of ['en','ja']){
  const f=fixture(lang);f.c.renderAgentReleaseList=()=>{};let sent;f.c.apiFetch=async(m,p,body)=>{sent=body;return{ok:false,status:500}};
  f.c.openAgentWindowForm({isConnected:true},{local_start:'01:00',local_end:'05:00',require_idle_minutes:0,require_unattended:false,require_ac_power:false,deadline_days:0},{tenant:'own',current:()=>true});
  assert.equal(f.fields.ac,undefined,lang);assert.equal(f.fields.unattended,undefined,lang);
  const texts=f.nodes.map(n=>String(n.text||'')).join(' ');
  assert.match(texts,lang==='en'?/A device always waits until it is on mains power and nobody is using it\./:/電源に接続されていることと、誰も使っていないことは、いつも条件に含まれます。/,lang);
  assert.doesNotMatch(texts,/Only on mains power|Only when nobody is using it|電源に接続しているときだけ|誰も使っていないときだけ/,lang);
  await f.nodes.find(n=>n.text===(lang==='en'?'Save':'保存')).handlers.click();
  assert.equal(sent.window.require_ac_power,true,lang);assert.equal(sent.window.require_unattended,true,lang);
 }
});

test('a saved rollout order can be removed; with none saved, an empty order is still refused',async()=>{
 const saved={waves:[{group:'Pilot',delay_days:0}]};
 const f=fixture();let sent;f.c.apiFetch=async(m,p,body)=>{sent=body;return{ok:false,status:500}};
 f.c.openAgentWavesForm({isConnected:true},saved,[],{tenant:'own',current:()=>true});
 const g=f.nodes.find(n=>n.tag==='input');g.value='';g.handlers.input();
 await f.nodes.find(n=>n.text==='Save').handlers.click();
 assert.deepEqual(JSON.parse(JSON.stringify(sent)),{intent:'schedule',waves:{waves:[]}});
 const e=fixture();e.c.openAgentWavesForm({isConnected:true},null,[],{tenant:'own',current:()=>true});
 await e.nodes.find(n=>n.text==='Save').handlers.click();
 assert.equal(e.requests.length,0);assert.equal(e.toasts.length,1);
});

test('the order hint names priority only when the saved order has one',()=>{
 const plain=fixture();plain.c.openAgentWavesForm({isConnected:true},{waves:[{group:'Pilot',delay_days:0}]},[],{tenant:'own',current:()=>true});
 const text=plain.nodes.map(n=>String(n.text||'')).join(' ');
 assert.match(text,/follows the longest delay/);assert.doesNotMatch(text,/priority/);assert.match(text,/empty every group name and save/);
 const ranked=fixture();ranked.c.openAgentWavesForm({isConnected:true},{waves:[{group:'Pilot',delay_days:0,priority:5}],default_delay_days:3},[],{tenant:'own',current:()=>true});
 const r=ranked.nodes.map(n=>String(n.text||'')).join(' ');
 assert.match(r,/highest priority/);assert.match(r,/starts after 3 days/);assert.match(r,/stay as they are/);
});

test('a paused fleet can be resumed with a reason by a writer, and not by a reader',async()=>{
 const plan=basePlan({frozen:true,intent:'freeze',reason:'incident 42'});
 const reader=listFixture({permissions:['admin.agents.read'],plan});await reader.c.renderAgentReleaseList(reader.host);
 assert.ok(allNodes(reader.host).some(n=>n.text==='Paused: incident 42'));
 assert.equal(allNodes(reader.host).filter(n=>n.text==='Resume updates').length,0);
 const writer=listFixture({plan});await writer.c.renderAgentReleaseList(writer.host);
 const resume=allNodes(writer.host).find(n=>n.text==='Resume updates');assert.ok(resume);
 let sent;writer.c.renderAgentReleaseList=()=>{};writer.c.apiFetch=async(m,p,body)=>{sent=body;return planResponse(basePlan({frozen:false,intent:'freeze',reason:'fixed'}))};
 resume.onClick();
 const save=writer.nodes.findLast(n=>n.text==='Save');
 await save.handlers.click();assert.equal(sent,undefined);assert.ok(writer.fields.reason.error);
 writer.fields.reason.value='  fixed ';await save.handlers.click();
 assert.deepEqual(JSON.parse(JSON.stringify(sent)),{intent:'freeze',frozen:false,reason:'fixed'});
 assert.ok(writer.toasts.some(t=>t[1]==='ok'));
 assert.equal(writer.c.arRolloutSaveConfirmed(planResponse(basePlan({frozen:true,intent:'freeze',reason:'fixed'})),'own',sent),false);
});

test('a version published for two kinds of device is listed once',()=>{
 const {c}=fixture();c.atob=s=>Buffer.from(s,'base64').toString();
 const published={'windows/amd64':releaseEnvelope('0.5.2'),'darwin/arm64':releaseEnvelope('0.5.2','darwin','arm64'),'windows/arm64':releaseEnvelope('0.5.1','windows','arm64')};
 assert.equal(c.arRunningSummary(basePlan(),published),'whatever this deployment offers — now 0.5.2, 0.5.1');
});

test('the publish dialog says which tenants a publication reaches',()=>{
 const {c}=fixture();c.operatingOrganizationName='Kaede Foods';
 assert.match(c.arPublicationScopeNote('deployment').text,/^Publishes for the devices of every tenant\./);
 assert.match(c.arPublicationScopeNote('tenant_x').text,/^Publishes for the devices of Kaede Foods only\. From then on/);
 const ja=fixture('ja').c;ja.operatingOrganizationName='Kaede Foods';
 assert.match(ja.arPublicationScopeNote('tenant_x').text,/^「Kaede Foods」の端末だけに公開します。/);
});

test('with a signed release file the fields it decides are locked and say so',()=>{
 const f=fixture();const host={};
 f.c.window={_arReleaseReadContext:{host,scope:'deployment',current:()=>true,signingKnown:true,canSign:false},_arLastPublished:{}};
 f.c.openAgentReleaseForm(host);
 const [pkg,signed]=f.nodes.filter(n=>n.type==='file');
 const decided=[f.fields.target.el,f.fields.version.el,f.fields.url.el],note=f.nodes.find(n=>/the file's own/.test(String(n.text)));
 assert.ok(decided.every(n=>!n.disabled));assert.equal(note.hidden,'hidden');
 signed.files=[{text:async()=>'{}'}];signed.handlers.change();
 assert.ok(decided.every(n=>n.disabled));assert.equal(note.hidden,false);assert.ok(!pkg.disabled);
 f.fields.target.set('windows/arm64');pkg.files=[{name:'DsseAgent-0.5.2-windows-x64.msi'}];pkg.handlers.change();
 assert.equal(f.fields.target.value,'windows/arm64');
 signed.files=[];signed.handlers.change();
 assert.ok(decided.every(n=>!n.disabled));assert.equal(note.hidden,true);
});

test('a refused publication says it was not published, and why',async()=>{
 const f=fixture();const host={};
 f.c.window={_arReleaseReadContext:{host,scope:'deployment',current:()=>true,signingKnown:true,canSign:true},_arLastPublished:{}};
 f.c.arHash=async()=>'a'.repeat(64);
 f.c.apiFetch=async()=>({ok:false,status:409,body:{error:'this control plane will not sign 0.5.0 for windows/amd64: the signing floor for that target is "0.5.1"'}});
 f.c.openAgentReleaseForm(host);
 const [pkg]=f.nodes.filter(n=>n.type==='file');pkg.files=[{name:'DsseAgent-0.5.0-windows-x64.msi',size:32}];pkg.handlers.change();
 f.fields.url.set('https://example.test/agent.msi');
 await f.nodes.find(n=>n.text==='Publish').handlers.click();
 const progress=f.nodes.find(n=>n.class==='ui-muted'&&n.role==='alert');
 assert.match(progress.textContent,/^Not published: A newer version is already published for these devices/);
 assert.match(progress.title,/signing floor/);
});

test('connector programs name their targets and the tenant in the reader\'s words, and a refusal reads as one',async()=>{
 const f=fixture();
 Object.assign(f.c,{operateTenant:'',operatingOrganizationName:'Kaede Foods',idpSession:{auth_method:'admin_session'},localStorage:{getItem:()=>''},crypto:{subtle:{digest:async()=>new Uint8Array(32).buffer}},connectorProgramsLoader:()=>()=>{}});
 f.c.arUploadConnectorProgram=async()=>({ok:false,status:403,body:{error:'admin permission admin.platform.write is required'}});
 const card=f.c.arConnectorProgramsSection(()=>true,'tenant_x'),nodes=allNodes(card);
 assert.deepEqual(nodes.filter(n=>n.tag==='option').map(n=>n.text),['Linux (x86-64)','Linux (Arm64)']);
 assert.ok(nodes.some(n=>n.tag==='strong'&&n.text==='Kaede Foods'&&n.title==='tenant_x'));
 assert.ok(!nodes.some(n=>n.text==='tenant_x'));
 const file=nodes.find(n=>n.type==='file'),pair=nodes.find(n=>n.tag==='select'),error=nodes.find(n=>n.role==='alert');error.style={};
 file.files=[{size:3,arrayBuffer:async()=>new Uint8Array([1,2,3]).buffer}];pair.value='linux/amd64';
 await nodes.find(n=>n.text==='Add it').handlers.click();
 assert.match(error.textContent,/^The program was not added: Your role does not allow this/);assert.doesNotMatch(error.textContent,/may already/);
});

test('the way to another organization names the button the Tenants screen offers',()=>{
 const src=readFileSync(new URL('./agentreleases.js',import.meta.url),'utf8');
 assert.match(src,/open Tenants and choose Enter tenant on that organization/);
 assert.doesNotMatch(src,/choose Manage/);
 assert.match(readFileSync(new URL('./organizations.js',import.meta.url),'utf8'),/en: "Enter tenant", ja: "テナントに入る"/);
});

// A version published inside a tenant replaces the shared one for that kind of device, and nothing returned the
// tenant to the shared version. Its row says it is the tenant's own, and the operator can withdraw it.
function ownReleaseFixture({lang='en',operator=true,permissions=['*'],scope='own',reply}={}){
 const f=listFixture({operator,permissions});
 if(lang==='ja')f.c.bl=x=>x.ja;
 const confirmations=[];f.c.uiConfirm=async spec=>{confirmations.push(spec);return true};
 f.c.apiFetch=async(method,path,body)=>{f.requests.push([method,path]);const p=path.replace(/\?.*$/,'');
  if(method==='DELETE')return reply(method,path);
  if(p==='/admin/agent-rollout')return planResponse(basePlan());
  if(p==='/admin/agent-updates')return{ok:true,status:200,body:{schema_version:'admin_agent_updates.v1',request_tenant_id:'own',tenant_id:scope,
   envelopes:{'windows/amd64':releaseEnvelope('0.6.0'),'darwin/arm64':releaseEnvelope('0.5.4','darwin','arm64')},pending:{},own_targets:scope==='deployment'?[]:['windows/amd64']}};
  if(p==='/admin/enrolled-devices')return{ok:true,status:200,body:{schema_version:'admin_enrolled_inventory.v1',tenant_id:'own',devices:[]}};
  return{ok:true,status:200,body:{schema_version:'admin_agent_update_sign_floor.v1',tenant_id:scope,floors:{},signing_public_key:'no'}}};
 if(scope==='deployment')f.c.answeringForTheDeployment=()=>true;
 return{...f,confirmations};
}

test('a tenant\'s own version is marked on its row, and an operator can withdraw it after confirming',async()=>{
 const f=ownReleaseFixture({reply:()=>({ok:true,status:200,body:{schema_version:'admin_agent_updates.v1',tenant_id:'own',
  withdrawn:{platform:'windows',arch:'amd64',versions:{active:'0.6.0'}},offered:'0.5.4'}})});
 await f.c.renderAgentReleaseList(f.host);
 assert.equal(allNodes(f.host).filter(n=>n.text==='This tenant\'s own version ').length,1,'only the tenant\'s own row is marked');
 const buttons=allNodes(f.host).filter(n=>n.text==='Withdraw');
 assert.equal(buttons.length,1);
 await buttons[0].handlers.click();
 assert.equal(f.confirmations.length,1);
 assert.match(f.confirmations[0].title,/Windows \(64-bit\)/);
 const del=f.requests.find(r=>r[0]==='DELETE');
 assert.equal(del[1],'/admin/agent-updates?platform=windows&arch=amd64&expected_tenant_id=own');
 assert.deepEqual(f.toasts.at(-1),['Withdrawn. These devices are now offered 0.5.4, the version published for every tenant.','ok']);
});

test('withdrawing says what happened in Japanese, and a refusal or an unconfirmed answer is not called a withdrawal',async()=>{
 for(const [reply,want,kind] of [
  [{ok:true,status:200,body:{schema_version:'admin_agent_updates.v1',tenant_id:'own',withdrawn:{platform:'windows',arch:'amd64',versions:{active:'0.6.0'}},offered:''}},
   '取り下げました。この種類の端末には、すべてのテナント向けのバージョンを公開していないため、配布するバージョンはありません。','ok'],
  [{ok:false,status:404,body:{error:'this tenant has no release of its own for windows/amd64'}},
   'この種類の端末には、このテナント専用のバージョンがありません。再読み込みして、配布しているバージョンを確かめてください。','err'],
  [{ok:false,status:403,body:{error:'admin permission admin.platform.write is required'}},'取り下げられませんでした。この操作をする権限がありません。','err'],
  [{ok:false,status:503,body:{error:'store down'}},'取り下げたかどうか、確かめられませんでした。再読み込みして確かめてください。','err'],
  [{ok:true,status:200,body:{schema_version:'admin_agent_updates.v1',tenant_id:'own',withdrawn:{platform:'darwin',arch:'arm64',versions:{}},offered:''}},
   '取り下げたかどうか、確かめられませんでした。再読み込みして確かめてください。','err'],
 ]){
  const f=ownReleaseFixture({lang:'ja',reply:()=>reply});
  await f.c.renderAgentReleaseList(f.host);
  assert.ok(allNodes(f.host).some(n=>n.text==='このテナント専用のバージョン '));
  await allNodes(f.host).find(n=>n.text==='取り下げる').handlers.click();
  assert.equal(f.confirmations[0].title,'このテナント専用のバージョンを取り下げますか？');
  assert.deepEqual(f.toasts.at(-1),[want,kind],JSON.stringify(reply));
 }
});

test('Withdraw is offered only to an operator who may publish, and never for the version published for every tenant',async()=>{
 for(const [opts,mark] of [[{operator:false},1],[{permissions:['admin.agents.read']},1],[{scope:'deployment'},0]]){
  const f=ownReleaseFixture({...opts,reply:()=>{throw new Error('no withdrawal may be sent')}});
  await f.c.renderAgentReleaseList(f.host);
  assert.equal(allNodes(f.host).filter(n=>n.text==='Withdraw').length,0,JSON.stringify(opts));
  assert.equal(allNodes(f.host).filter(n=>n.text==='This tenant\'s own version ').length,mark,JSON.stringify(opts));
 }
});

test('a catalogue answer from an older control plane, without own targets, still reads; a malformed one does not',()=>{
 const {c}=fixture();
 const body=extra=>({ok:true,status:200,body:{schema_version:'admin_agent_updates.v1',tenant_id:'own',envelopes:{},pending:{},...extra}});
 assert.deepEqual(JSON.parse(JSON.stringify(c.arCatalogueBody(body({}),'own').own_targets)),[]);
 assert.throws(()=>c.arCatalogueBody(body({own_targets:['linux/amd64']}),'own'));
 assert.throws(()=>c.arCatalogueBody(body({own_targets:'windows/amd64'}),'own'));
});
