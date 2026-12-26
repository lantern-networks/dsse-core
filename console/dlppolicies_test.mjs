import {readFileSync} from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';import test from 'node:test';
const source=readFileSync(new URL('./dlppolicies.js',import.meta.url),'utf8');
const library=readFileSync(new URL('./dlplibrary.js',import.meta.url),'utf8');
function fixture(overrides={}){
 const states=[],buttons=[],calls=[];const defaults={policies:[],classifiers:[],datasets:[],domains:[]};
 const el=(tag,props={},children=[])=>{if(tag==='button')buttons.push(props.text);return {appendChild(){},innerHTML:'',style:{}}};
 const context=vm.createContext({el,bl:x=>x.en,idpSession:{permissions:['admin.dlp.read','admin.dlp.write']},uiState:(_node,state,_message,retry)=>states.push({state,retry}),freshRender:()=>()=>true,emptyBox:()=>({}),simpleTable:()=>({}),uiBadge:()=>({}),apiFetch:async(_method,path)=>{calls.push(path);const key={'/admin/dlp-policies':'policies','/admin/dlp-classifiers':'classifiers','/admin/dlp-fingerprints':'datasets','/admin/organization-domains':'domains'}[path];return overrides[key]||{ok:true,status:200,body:{[key]:defaults[key]}};}});
 vm.runInContext(library,context);vm.runInContext(source,context);return {context,states,buttons,calls,el};
}
for(const key of ['policies','classifiers','datasets']){
 for(const [name,response] of Object.entries({http:{ok:false,status:503},missing:{ok:true,body:{}},shape:{ok:true,body:{[key]:{}}},entry:{ok:true,body:{[key]:[42]}}})){
 test(`${key} ${name} failure blocks its required operation`,async()=>{const f=fixture({[key]:response});if(key==='policies'){await f.context.renderDLPPoliciesView(f.el('div'));assert.equal(f.states.at(-1).state,'error');assert.equal(f.states.at(-1).retry.label,'Retry');assert.equal(f.buttons.includes('+ Add policy'),false);}else{await assert.rejects(f.context.dlpEditorDependencies());}});
 }
}
test('explicit null empty slices are valid, and successful empty data enables creation',async()=>{const f=fixture(Object.fromEntries(['policies','classifiers','datasets'].map(key=>[key,{ok:true,body:{[key]:null}}])));assert.equal(Object.values(await f.context.dlpEditorDependencies()).every(v=>v.length===0),true);await f.context.renderDLPPoliciesView(f.el('div'));assert.equal(f.buttons.includes('+ Add policy'),true);assert.equal(f.states.some(s=>s.state==='error'),false);});
test('obsolete request failure does not replace a newer render',async()=>{const f=fixture({policies:{ok:false,status:503}});f.context.freshRender=()=>()=>false;await f.context.renderDLPPoliciesView(f.el('div'));assert.deepEqual(f.states.map(s=>s.state),['loading']);});

test('risk counts require nonnegative safe whole numbers',()=>{const f=fixture();for(const value of ['', '12x','1.5','-1','1e3','Infinity','9007199254740992'])assert.equal(f.context.dlpWholeCount(value),null,value);for(const [value,want]of [['0',0],['12',12],[' 12 ',12],['9007199254740991',9007199254740991]])assert.equal(f.context.dlpWholeCount(value),want);});
function saveFixture(raw='12',types='2',from='1'){
 const fields={},writes=[],submit={disabled:false},saveError={style:{},scrollIntoView(){}};
 const field=(name,value)=>({get:()=>value,validate:()=>true,focus(){},setError:message=>fields[name]=message});
 const context=vm.createContext({bl:x=>x.en,missingIDs:[],submit,saveError,nameF:field('name','Observe'),idFields:[{id:'email',f:{get:()=>true}}],drEnableF:{get:()=>true},drCountF:field('count',raw),drTypesF:field('types',types),drSameF:{get:()=>true},drWinF:{get:()=> '300'},drClassF:{get:()=> 'any'},actionF:{get:()=> 'observe'},countF:field('from',from),scopeF:{get:()=> 'any'},existing:null,m:{close(){}},render(){},uiToast(){},_policies:[],apiFetch:async(...args)=>{writes.push(args);return {ok:true,body:{policies:[]}}}});
 vm.runInContext(library,context);vm.runInContext(source,context);
 const start=source.indexOf('    async function onSave()');const end=source.indexOf('\n  }\n\n  async function remove',start);vm.runInContext(source.slice(start,end),context);
 return {context,writes,fields,submit,saveError};
}
test('invalid risk input and all-zero thresholds do not submit',async()=>{for(const [a,b]of [['12x','2'],['12','1.2'],['0','0']]){const f=saveFixture(a,b);await f.context.onSave();assert.equal(f.writes.length,0);assert.ok(Object.values(f.fields).some(Boolean));assert.equal(f.submit.disabled,false);}});
test('in-flight saves coalesce and an error stays in the editor with retry enabled',async()=>{const f=saveFixture();let reject;f.context.apiFetch=(...args)=>{f.writes.push(args);return new Promise((_resolve,r)=>reject=r)};const first=f.context.onSave();assert.equal(f.submit.disabled,true);await f.context.onSave();assert.equal(f.writes.length,1);reject(new Error('save unavailable'));await first;assert.match(f.saveError.textContent,/^Whether the policy was saved could not be confirmed/);assert.equal(f.saveError.style.display,'');assert.equal(f.submit.disabled,false);f.context.apiFetch=async(...args)=>{f.writes.push(args);return {ok:true,body:{policies:[]}}};await f.context.onSave();assert.equal(f.writes.length,2);assert.equal(f.writes[1][2].device_risk[0].min_count,12);});

test('policy readers can list policies without editor-only configuration permission',async()=>{const f=fixture({policies:{ok:true,body:{policies:[{id:'p1',name:'Audit policy',identifiers:['email'],on_match:'observe'}]}},domains:{ok:false,status:403}});await f.context.renderDLPPoliciesView(f.el('div'));assert.equal(f.states.some(s=>s.state==='error'),false);assert.deepEqual(f.calls,['/admin/dlp-policies']);});

function identifierFixture(have,custom=[],edm=[]){
 const fields=[];
 const context=vm.createContext({existing:{identifiers:have},_library:{custom,edm},DLP_BUILTIN_IDENTIFIERS:[{id:'email',label:{en:'Email'}}],bl:x=>x.en,el:()=>({appendChild(){}}),uiField:options=>{const f={...options,get:()=>options.value,el:{}};fields.push(f);return f;}});
 const start=source.indexOf('    const have =');const end=source.indexOf('    // Device-risk condition',start);
 vm.runInContext(source.slice(start,end),context);
 return {fields,missing:vm.runInContext('typeof missingIDs === "undefined" ? [] : missingIDs',context)};
}
test('deleted custom and EDM references remain selected in the identifier picker',()=>{
 const f=identifierFixture(['email','old_custom','old_dataset']);
 assert.deepEqual(f.fields.filter(x=>x.value).map(x=>x.name),['id_email','id_old_custom','id_old_dataset']);
 assert.deepEqual(Array.from(f.missing),['old_custom','old_dataset']);
 const restored=identifierFixture(['old_custom','old_dataset'],[{name:'old_custom'}],[{name:'old_dataset',count:1}]);
 assert.equal(restored.missing.length,0);
});
test('unavailable selected identifiers block saving until explicitly deselected',async()=>{
 const f=saveFixture();f.context.missingIDs=['old_custom'];let selected=true;
 f.context.idFields.push({id:'old_custom',f:{get:()=>selected}});
 await f.context.onSave();assert.equal(f.writes.length,0);assert.match(f.saveError.textContent,/old_custom/);
 selected=false;await f.context.onSave();assert.equal(f.writes.length,1);assert.deepEqual(Array.from(f.writes[0][2].identifiers),['email']);
});
test('ordinary edits retain disabled status and metadata not exposed by this editor',async()=>{
 const f=saveFixture('12','2','5');f.context.existing={id:'retained',status:'disabled',min_count:5,metadata:{review:'retain'}};
 await f.context.onSave();assert.equal(f.writes.length,1);const saved=f.writes[0][2];
 assert.equal(saved.status,'disabled');assert.equal(saved.min_count,5);assert.equal(saved.metadata.review,'retain');assert.equal(saved.id,'retained');
});

function riskEditorFixture(risks){
 const f=saveFixture();f.context.existing={id:'risk-policy',device_risk:risks};const fields={};
 f.context.el=()=>({style:{}});
 f.context.uiField=options=>{let value=options.value;if(options.type==='select'&&!options.options.some(x=>x.value===value))value=options.options[0].value;const field={get:()=>value,set:v=>value=v,setError(){},focus(){},el:{querySelector:()=>({addEventListener(){}})}};fields[options.name]=field;return field};
 const start=source.indexOf('    const dr =');const end=source.indexOf('    const submit =',start);
 vm.runInContext('(()=>{'+source.slice(start,end)+';Object.assign(globalThis,{drEnableF,drCountF,drTypesF,drSameF,drWinF});})()',f.context);
 return {...f,riskFields:fields};
}
const riskConditions=[{min_count:0,min_distinct_types:3,same_destination:false,window_seconds:600,destination_class:'',severity:'medium'},{min_count:12,min_distinct_types:0,same_destination:true,window_seconds:900,destination_class:'personal',severity:'high'}];
test('name-only edits preserve zero thresholds, custom windows, severity and additional risk conditions',async()=>{
 for(const window_seconds of [0,600]){const conditions=structuredClone(riskConditions);conditions[0].window_seconds=window_seconds;const f=riskEditorFixture(conditions);await f.context.onSave();assert.equal(f.writes.length,1);assert.deepEqual(JSON.parse(JSON.stringify(f.writes[0][2].device_risk)),conditions);assert.deepEqual(f.context.existing.device_risk,conditions);}
 const conditions=structuredClone(riskConditions);conditions[0].min_count=12;conditions[0].min_distinct_types=0;const f=riskEditorFixture(conditions);await f.context.onSave();assert.equal(f.writes[0][2].device_risk[0].min_distinct_types,0);
});
test('editing the first risk condition preserves its severity and all other conditions',async()=>{
 const before=structuredClone(riskConditions),f=riskEditorFixture(before);f.riskFields.dr_count.set('5');await f.context.onSave();const saved=JSON.parse(JSON.stringify(f.writes[0][2].device_risk));assert.deepEqual(saved,[{...before[0],min_count:5},before[1]]);assert.deepEqual(before,riskConditions);
});
test('explicitly disabling risk conditions removes them and re-enabling retains the configured conditions',async()=>{
 const f=riskEditorFixture(structuredClone(riskConditions));f.riskFields.dr_on.set(false);await f.context.onSave();assert.deepEqual(Array.from(f.writes[0][2].device_risk),[]);
 const restored=riskEditorFixture(structuredClone(riskConditions));restored.riskFields.dr_on.set(false);restored.riskFields.dr_on.set(true);await restored.context.onSave();assert.deepEqual(JSON.parse(JSON.stringify(restored.writes[0][2].device_risk)),riskConditions);
});

// The policy list showed a built-in identifier by its id ("my_number"); it is named as the editor names it, and a
// custom identifier keeps its own name (0.5.2 walk, 2026-12-11).
test('the policy list names built-in identifiers as the editor does',()=>{
 const src=readFileSync(new URL('./dlppolicies.js',import.meta.url),'utf8');
 const c=vm.createContext({bl:x=>x.ja,DLP_BUILTIN_IDENTIFIERS:[{id:'my_number',label:{en:'My Number',ja:'マイナンバー'}}]});
 vm.runInContext(src,c);
 assert.equal(c.dlpIdentifierLabel('my_number'),'マイナンバー');
 assert.equal(c.dlpIdentifierLabel('社員番号_custom'),'社員番号_custom');
 assert.match(src,/uiBadge\(dlpIdentifierLabel\(id\), "warn"\)/);
});

test('the editor sets from how many values a policy acts',async()=>{
 for(const bad of ['','0','-1','1.5','ten']){const f=saveFixture('12','2',bad);await f.context.onSave();assert.equal(f.writes.length,0,bad);assert.match(f.fields.from,/1 or more/);}
 for(const [typed,saved] of [['1',0],['10',10]]){const f=saveFixture('12','2',typed);f.context.existing={id:'p',min_count:7};await f.context.onSave();assert.equal(f.writes[0][2].min_count,saved);}
 assert.match(source,/name: "min_count"[^\n]*value: String\(dlpPolicyMinCount\(existing\) \|\| 1\)/);
 assert.match(source,/body: \[nameF\.el, actionF\.el, countF\.el/);
});

test('a policy that acts only from a number of detections says so in the list',async()=>{
 const rows=[];
 const node=(tag,props={},children=[])=>({tag,...props,children:[children].flat(Infinity).filter(Boolean),appendChild(){},style:{}});
 const text=n=>!n||typeof n!=='object'?'':(n.text||'')+(n.children||[]).map(text).join('');
 const context=vm.createContext({el:node,bl:x=>x.ja,idpSession:{permissions:['admin.dlp.read']},uiState(){},freshRender:()=>()=>true,emptyBox:()=>({}),
  simpleTable:(heads,r)=>{rows.push(...r);return {};},uiBadge:t=>node('badge',{text:t}),
  apiFetch:async()=>({ok:true,status:200,body:{policies:[{id:'p1',name:'Bulk',identifiers:['email'],on_match:'block',min_count:3},{id:'p2',name:'One',identifiers:['email'],on_match:'block',min_count:1}]}})});
 vm.runInContext(library,context);vm.runInContext(source,context);
 await context.renderDLPPoliciesView(node('div'));
 assert.equal(rows.length,2);
 assert.match(text(rows[0][2]),/3件以上のとき/);
 assert.doesNotMatch(text(rows[1][2]),/件以上/);
 assert.equal(context.dlpPolicyMinCount({}),0);
});

// The DSSE Edge does not verify which account receives an upload, so every account scope acted as "any account".
// The editor offers no scope, no company domains and no "Only to" personal accounts; a save is for any account.
test('the editor offers no account scope and saves a policy for any account',async()=>{
 const f=fixture();
 const deps=await f.context.dlpEditorDependencies();
 assert.deepEqual(Object.keys(deps).sort(),['custom','edm']);
 assert.ok(!f.calls.includes('/admin/organization-domains'));
 const code=source.replace(/^\s*\/\/.*$/gm,'');
 assert.match(code,/function dlpEditorDependencies/);
 for(const word of ['scopeF','dlpInstanceScopeLabel','organization-domains','Corporate or unverified','会社のアカウント','会社のドメイン','Only to','対象の宛先','Apply to which account','対象のアカウント'])
  assert.ok(!code.includes(word),word);
 const saved=saveFixture();saved.context.existing={id:'scoped',instance_scope:'corporate',device_risk:[{min_count:12,min_distinct_types:2,same_destination:true,window_seconds:300,destination_class:'personal',severity:'high'}]};
 await saved.context.onSave();assert.equal(saved.writes.length,1);
 assert.equal(saved.writes[0][2].instance_scope,'');
 assert.equal(saved.writes[0][2].device_risk[0].destination_class,'');
});

test('the policy list has no account column',async()=>{
 let heads=null;
 const node=(tag,props={},children=[])=>({tag,...props,children:[children].flat(Infinity).filter(Boolean),appendChild(){},style:{}});
 for(const lang of ['en','ja']){
  const context=vm.createContext({el:node,bl:x=>x[lang],idpSession:{permissions:['admin.dlp.read']},uiState(){},freshRender:()=>()=>true,emptyBox:()=>({}),
   simpleTable:(h)=>{heads=h;return {};},uiBadge:t=>node('badge',{text:t}),
   apiFetch:async()=>({ok:true,status:200,body:{policies:[{id:'p1',name:'Scoped',identifiers:['email'],on_match:'block',instance_scope:'personal'}]}})});
  vm.runInContext(library,context);vm.runInContext(source,context);
  await context.renderDLPPoliciesView(node('div'));
  assert.deepEqual(Array.from(heads),lang==='en'?['Name','Detects','Action','Device risk']:['名前','検出するもの','動作','端末のリスク'],lang);
 }
});
