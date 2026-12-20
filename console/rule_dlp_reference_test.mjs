import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

function dlpSelectorFixture(reply, existing='saved-policy') {
  const select={disabled:false,value:'',options:[],replaceChildren(...options){this.options=options;this.value=options[0]?.value||'';}};
  const errors=[];const field={el:{querySelector:()=>select},setError:m=>errors.push(m)};
  const ctx=vm.createContext({bl:b=>b.en,el:(_tag,props)=>props,apiFetch:()=>reply});
  vm.runInContext(readFileSync(new URL('./rules.js',import.meta.url),'utf8'),ctx);
  return {select,errors,start:()=>ctx.loadRuleDLPPolicies(field,existing)};
}
test('rule DLP selection survives loading and a temporarily unavailable list',async()=>{
  let resolve;const f=dlpSelectorFixture(new Promise(r=>resolve=r));const pending=f.start();
  assert.equal(f.select.value,'saved-policy');assert.equal(f.select.disabled,true);
  resolve({ok:false,status:503});await pending;
  assert.equal(f.select.value,'saved-policy');assert.equal(f.select.disabled,true);assert.match(f.errors.at(-1),/unchanged/);
});
test('the rule editor retains a missing reference and offers a replacement',async()=>{
  const f=dlpSelectorFixture(Promise.resolve({ok:true,body:{policies:[{id:'replacement', name:'Block uploads'}]}}));await f.start();
  assert.equal(f.select.value,'saved-policy');assert.equal(f.select.disabled,false);
  assert.deepEqual(f.select.options.map(x=>x.value),['','replacement','saved-policy']);
  assert.match(f.errors.at(-1),/Choose a replacement/);
});
test('available policies replace placeholders without losing the current reference',async()=>{
  const f=dlpSelectorFixture(Promise.resolve({ok:true,body:{policies:[{id:'saved-policy',name:'Protection'},{id:'other',name:'Other'}]}}));await f.start();
  assert.equal(f.select.value,'saved-policy');assert.equal(f.select.disabled,false);assert.equal(f.select.options[1].text,'Protection');assert.equal(f.select.options.length,3);
});

test('Internet Access identifies the missing policy and distinguishes a catalog read failure', () => {
  const ctx = vm.createContext({
    bl: text => text.en,
    uiBadge: label => label,
    el: (_tag, props, child) => ({text: props.text, children: [child], appendChild(item) { this.children.push(item); }})
  });
  vm.runInContext(readFileSync(new URL('./rules.js', import.meta.url), 'utf8'), ctx);
  const rule = {action: {dlp: {policy_id: 'old-policy'}}, dlp_policy_warning: 'missing'};
  const missing = ctx.statusCellFor(rule, true).children;
  assert.ok(missing.includes('DLP policy missing'));
  assert.match(missing.at(-1).text, /blocked.*old-policy/);
  rule.dlp_policy_warning = 'unverified';
  const unverified = ctx.statusCellFor(rule, true).children;
  assert.ok(unverified.includes('Could not verify DLP policy'));
  assert.ok(!unverified.includes('DLP policy missing'));
});
