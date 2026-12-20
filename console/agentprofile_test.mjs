import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

const source = readFileSync(new URL('./agentprofile.js', import.meta.url), 'utf8');
function fixture(realResult = false) {
  const fields = {}, nodes = [], calls = [], made = [], notices = [];
  function el(tag, props = {}, children = []) {
    const node = {tag, ...props, style: {}, disabled: false, children: [], listeners: {},
      appendChild(child) { if (child) this.children.push(child); },
      addEventListener(event, handler) { this.listeners[event] = handler; },
    };
    Object.defineProperty(node, 'innerHTML', {set() { this.children = []; }});
    for (const child of children) node.appendChild(child);
    nodes.push(node); return node;
  }
  const context = vm.createContext({el, bl: text => text.en, performance: {now: () => 1},
    uiToast: message => notices.push(message),
    uiField(spec) {
      const field = {el: el('div'), value: spec.value || '',
        get() { return this.value; }, set(value) { this.value = value; },
        setError(message) { this.error = message; },
      };
      fields[spec.name] = field; return field;
    },
    apiFetch: async (...args) => { calls.push(args); return {ok: true, body: {payload_b64: 'signed'}}; },
  });
  vm.runInContext(source, context);
  vm.runInContext('_profileOptions = {device_groups:[{name:"group-a"},{name:"group-b"}]}; _profileEndpoints = [{value:"a=https://a.example.test",on:true},{value:"b=https://b.example.test",on:true}];', context);
  if (!realResult) context.showAgentProfileMade = (body, group) => made.push({body, group});
  context.renderAgentProfileForm(el('div'));
  fields.group.set('group-a');
  const submit = nodes.find(n => n.text === 'Make the configuration');
  return {context, fields, nodes, calls, made, notices, submit, click: () => submit.listeners.click()};
}

test('issued profile and subsequent token dialog retain the submitted group while form changes', async () => {
  for (const group of ['group-a', '']) {
    const f = fixture(); f.fields.group.set(group); let finish;
    f.context.apiFetch = (...args) => { f.calls.push(args); return new Promise(resolve => { finish = resolve; }); };
    const pending = f.click();
    assert.equal(f.calls[0][2].group, group); assert.equal(f.submit.disabled, true);
    f.fields.group.set('group-b');
    const body = {payload_b64: 'signed'}; finish({ok: true, body}); await pending;
    assert.equal(f.made[0].group, group); assert.equal(f.made[0].body, body);
    assert.equal(f.fields.group.get(), 'group-b'); assert.equal(f.submit.disabled, false);
    assert.equal(f.calls[0][3], 'control');
  }
});

test('profile result and token dialog refuse an operator selection changed after form creation', async () => {
  const f = fixture(); let finish;
  f.context.apiFetch = (...args) => { f.calls.push(args); return new Promise(resolve => { finish = resolve; }); };
  const pending = f.click();
  f.context.operateTenant = 'another-tenant';
  finish({ok: true, body: {payload_b64: 'signed'}}); await pending;
  assert.equal(f.made.length, 0);
  assert.equal(f.calls.length, 1);
  assert.equal(f.notices.length, 1);

  const tokens = tokenFixture();
  tokens.context.operateTenant = 'another-tenant';
  await tokens.send();
  assert.equal(tokens.calls.length, 0);
  assert.equal(tokens.notices.length, 1);
});

test('reentrant issuance makes one request and permits the next request after completion', async () => {
  const f = fixture(); let finish;
  f.context.apiFetch = (...args) => { f.calls.push(args); return new Promise(resolve => { finish = resolve; }); };
  const first = f.click(); const duplicate = f.click(); assert.equal(f.calls.length, 1);
  finish({ok: true, body: {}}); await first; await duplicate; f.fields.group.set('group-b');
  const next = f.click(); assert.equal(f.calls.length, 2); assert.equal(f.calls[1][2].group, 'group-b');
  finish({ok: true, body: {}}); await next;
});

test('HTTP and transport failures do not issue a token dialog and can be retried with a new group', async () => {
  for (const failure of [{ok: false, status: 500, body: {error: 'unavailable'}}, new Error('offline')]) {
    const f = fixture(); f.context.apiFetch = async () => { if (failure instanceof Error) throw failure; return failure; };
    await f.click(); assert.equal(f.submit.disabled, false); assert.equal(f.made.length, 0); assert.equal(f.notices.length, 1);
    f.fields.group.set('group-b'); f.context.apiFetch = async () => ({ok: true, body: {}});
    await f.click(); assert.equal(f.made[0].group, 'group-b');
  }
});

test('no destination or missing explicit acknowledgments refuses issuance', async () => {
  for (const kind of ['endpoints', 'posture', 'virtual-machine']) {
    const f = fixture();
    if (kind === 'endpoints') vm.runInContext('_profileEndpoints.forEach(e => e.on = false)', f.context);
    if (kind === 'posture') f.nodes.find(n => n.value === 'fail-open').checked = true;
    if (kind === 'virtual-machine') f.nodes.find(n => n.value === 'allowed').checked = true;
    await f.click(); assert.equal(f.calls.length, 0); assert.equal(f.made.length, 0); assert.equal(f.submit.disabled, false);
  }
});

test('acknowledged choices and destination order are submitted unchanged', async () => {
  const f = fixture(); f.nodes.find(n => n.value === 'fail-open').checked = true; f.fields.ack.set(true);
  f.nodes.find(n => n.value === 'allowed').checked = true; f.fields.vmack.set(true);
  vm.runInContext('_profileEndpoints.reverse()', f.context); await f.click();
  const body = JSON.parse(JSON.stringify(f.calls[0][2]));
  assert.equal(body.posture, 'fail-open'); assert.equal(body.ack_fail_open, true);
  assert.equal(body.virtual_machine_egress, 'allowed'); assert.equal(body.ack_virtual_machine_egress, true);
  assert.deepEqual(body.transport_endpoints, ['b=https://b.example.test', 'a=https://a.example.test']);
});


function tokenFixture() {
  const f = fixture(true);
  vm.runInContext(readFileSync(new URL('./enrolmenttokens.js', import.meta.url), 'utf8'), f.context);
  f.context.uiModal = () => ({close() {}});
  f.context.navigator = {userAgent: 'test'};
  f.context.showEnrolTokenOnce = body => f.made.push(body);
  f.context.showAgentProfileMade({}, 'group-a');
  // The dialog asks once, as it opens, whether this tenant's tokens can be used yet; only what the token buttons
  // send is counted below.
  f.opening = f.calls.splice(0);
  f.tokenButton = f.nodes.find(n => n.text === 'Make the tokens');
  f.tokenError = f.nodes.find(n => n.role === 'alert');
  f.send = () => f.tokenButton.listeners.click();
  return f;
}

test('profile token issuance rejects invalid counts before posting', async () => {
  const f = tokenFixture();
  for (const raw of ['0', '-1', '1.5', 'abc', '501', '']) {
    f.fields.count.set(raw); await f.send(); assert.equal(f.calls.length, 0);
    assert.match(f.fields.count.error, /1 to 500/);
  }
});

test('profile partial issuance preserves returned secrets and the requested count without reentry', async () => {
  const f = tokenFixture(); f.fields.count.set('3'); let finish;
  f.context.apiFetch = (...args) => { f.calls.push(args); return new Promise(resolve => { finish = resolve; }); };
  const pending = f.send(); f.fields.count.set('5'); await f.send(); assert.equal(f.calls.length, 1);
  const tokens = [{token: {id: 'one'}, secret: 'exact-secret'}];
  finish({ok: false, status: 409, body: {partial: true, tokens}}); await pending;
  assert.equal(f.made.length, 1); assert.equal(f.made[0].tokens, tokens);
  assert.equal(f.made[0].requested_count, 3); assert.equal(f.made[0].partial, true);
  assert.match(f.tokenError.textContent, /may already have been created/); assert.equal(f.tokenButton.disabled, false);
  assert.equal(f.calls[0][2].group, 'group-a'); assert.equal(f.calls[0][3], 'control');
});

test('profile uncertain and malformed responses stay visible without disclosure or automatic retry', async () => {
  for (const reply of [new Error('offline'), {ok: false, status: 503},
    {ok: false, status: 409, body: {partial: true, tokens: []}},
    {ok: false, status: 409, body: {partial: true, tokens: [{}]}},
    {ok: true, body: {}}, {ok: true, body: {tokens: []}}]) {
    const f = tokenFixture(); f.context.apiFetch = async (...args) => {
      f.calls.push(args); if (reply instanceof Error) throw reply; return reply;
    };
    await f.send(); assert.equal(f.calls.length, 1); assert.equal(f.made.length, 0);
    assert.match(f.tokenError.textContent, /reload the unused-token list/);
    assert.equal(f.tokenError.style.display, ''); assert.equal(f.tokenButton.disabled, false);
  }
});

test('profile definitive refusal can be retried and success clears the previous error', async () => {
  const f = tokenFixture();
  f.context.apiFetch = async () => ({ok: false, status: 400, body: {error: '<b>invalid request</b>'}});
  await f.send(); assert.equal(f.tokenError.textContent, '<b>invalid request</b>'); assert.equal(f.made.length, 0);
  f.context.apiFetch = async () => ({ok: true, body: {tokens: [{token: {id: 'one'}, secret: 'secret'}]}});
  await f.send(); assert.equal(f.made.length, 1); assert.equal(f.tokenError.style.display, 'none');
});

// A Mac is offered the Apple silicon set: no Mac browser says its processor (Chrome and Safari both report
// "Intel Mac OS X 10_15_7" and "MacIntel" on Apple silicon), and the Mac package is built for Apple silicon.
// Windows is read from the browser, Arm or not.
test('the machine kind offered first is the one the browser is on, a Mac as Apple silicon', () => {
  const chromeOnAMac = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36';
  const safariOnAMac = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15';
  const edgeOnWindows = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0';
  for (const [navigator, want] of [
    [{userAgent: chromeOnAMac, platform: 'MacIntel', userAgentData: {platform: 'macOS'}}, 'darwin/arm64'],
    [{userAgent: safariOnAMac, platform: 'MacIntel'}, 'darwin/arm64'],
    [{userAgent: edgeOnWindows, platform: 'Win32', userAgentData: {platform: 'Windows'}}, 'windows/amd64'],
    [{userAgent: edgeOnWindows.replace('Win64; x64', 'ARM64'), platform: 'Win32'}, 'windows/arm64'],
  ]) {
    const f = fixture(true);
    vm.runInContext(readFileSync(new URL('./enrolmenttokens.js', import.meta.url), 'utf8'), f.context);
    f.context.uiModal = () => ({close() {}});
    f.context.navigator = navigator;
    f.context.showAgentProfileMade({}, 'group-a');
    assert.equal(f.fields.platform.get(), want, navigator.userAgent);
  }
});

// Review R4-3: the device settings screen issued tokens by the group's name alone, so after a rename and a new
// group given the old name, the token put the device in the new group. The id the group had when it was chosen
// now goes with the name, and an old group called "*" is not offered.
test('the device settings screen sends the chosen group id with the name it issues tokens for', async () => {
  const f = fixture();
  const specs = [];
  const field = f.context.uiField;
  f.context.uiField = spec => { specs.push(spec); return field(spec); };
  vm.runInContext('_profileOptions = {device_groups:[{id:"dg_fin",name:"Finance"},{id:"dg_star",name:"*"}]};', f.context);
  const made = [];
  f.context.showAgentProfileMade = (body, group, ctx, groupID) => made.push({group, groupID});
  f.context.renderAgentProfileForm(f.context.el('div'));
  // An old group called "*" would mean every device to a token; it is not offered.
  assert.deepEqual(Array.from(specs.find(spec => spec.name === 'group').options, o => o.value), ['', 'Finance']);
  const submit = f.nodes.filter(n => n.text === 'Make the configuration').pop();
  f.fields.group.set('Finance');
  await submit.listeners.click();
  assert.deepEqual(made.pop(), {group: 'Finance', groupID: 'dg_fin'});
  f.fields.group.set('');
  await submit.listeners.click();
  assert.deepEqual(made.pop(), {group: '', groupID: ''});
});

test('the tokens made with a configuration carry the group id it was made for', async () => {
  const f = tokenFixture();
  f.context.showAgentProfileMade({}, 'Finance', undefined, 'dg_fin');
  f.calls.splice(0);
  const button = f.nodes.filter(n => n.text === 'Make the tokens').pop();
  await button.listeners.click();
  const post = f.calls.find(call => call[1] === '/admin/enrolment-tokens');
  assert.equal(post[2].group, 'Finance'); assert.equal(post[2].group_id, 'dg_fin');

  const every = tokenFixture();
  every.context.showAgentProfileMade({}, '', undefined, '');
  every.calls.splice(0);
  await every.nodes.filter(n => n.text === 'Make the tokens').pop().listeners.click();
  const all = every.calls.find(call => call[1] === '/admin/enrolment-tokens');
  assert.equal(all[2].group, ''); assert.equal(Object.hasOwn(all[2], 'group_id'), false);
});

test('a group renamed since the configuration was made is refused with the way to choose it again', async () => {
  const f = tokenFixture();
  f.context.apiFetch = async (...args) => { f.calls.push(args); return args[1] === '/admin/enrolment-tokens'
    ? {ok: false, status: 409, body: {code: 'device_group_changed', error: 'device group changed'}} : {ok: true, status: 200, body: {}}; };
  f.context.showAgentProfileMade({}, 'Finance', undefined, 'dg_fin');
  await f.nodes.filter(n => n.text === 'Make the tokens').pop().listeners.click();
  assert.ok(f.notices.some(n => /renamed\. Close this form, open it again, and choose the group/.test(n)), f.notices.join(' | '));
  assert.equal(f.made.length, 0);
});

test('the bundle made with a configuration is asked for with the group id it was made for', async () => {
  const f = tokenFixture();
  const asked = [];
  f.context.downloadDeviceBundle = async (...args) => { asked.push(args); };
  f.context.showAgentProfileMade({}, 'Finance', undefined, 'dg_fin');
  f.fields.platform.el.querySelector = () => null; // the harness's field has no select inside
  await f.nodes.filter(n => n.text === 'Download everything for one device').pop().listeners.click();
  assert.equal(asked.length, 1);
  assert.equal(asked[0][1], 'Finance'); assert.equal(asked[0][7], 'dg_fin');
});
