import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// Defects found writing the Devices help: a refusal read as "may already be applied", buttons a read-only role is
// always refused, an empty list that promised adding lets a device connect, captive portal tuning named as a group
// setting, certificate days counted at the last presentation, "Show all" that kept the search, a note shown
// nowhere, a group typed as free text, and devices past the first page of reports read as not reporting.
const source = readFileSync(new URL('./devices.js', import.meta.url), 'utf8');

function fixture({lang = 'en', session, reply} = {}) {
  const calls = [], toasts = [], states = [], confirmations = [];
  let body;
  function el(tag, attrs = {}, children = []) {
    const handlers = {};
    let text = attrs.text || '';
    const node = {tag, style: {}, attributes: {...attrs}, children: [], disabled: attrs.disabled != null && attrs.disabled !== undefined,
      value: attrs.value ?? '', classList: {add() {}, remove() {}},
      appendChild(child) { if (child) { this.children.push(child); child.parentNode = this; } return child; },
      setAttribute(name, value) { this.attributes[name] = value; },
      getAttribute(name) { return this.attributes[name] ?? null; },
      remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter(c => c !== this); this.parentNode = null; },
      querySelector(selector) { return this.querySelectorAll(selector)[0] || null; },
      querySelectorAll(selector) {
        const matches = c => selector.startsWith('[') ? Object.hasOwn(c.attributes, selector.slice(1, -1)) : c.tag === selector;
        return this.children.flatMap(c => [c, ...c.querySelectorAll('*')]).filter(c => selector === '*' || matches(c));
      },
      addEventListener(name, fn) { (handlers[name] ||= []).push(fn); },
      fire(name) { return Promise.all((handlers[name] || []).map(fn => fn({target: this, stopPropagation() {}}))); },
      click() { return attrs.onClick ? attrs.onClick({target: this, stopPropagation() {}}) : this.fire('click'); },
      focus() {}, contains() { return true; },
      getBoundingClientRect() { return {top: 100, bottom: 120, right: 900}; }, offsetHeight: 200,
    };
    Object.defineProperty(node, 'isConnected', {get() { return this.__connected ?? (this === body || !!this.parentNode?.isConnected); }, set(v) { this.__connected = v; }});
    Object.defineProperty(node, 'textContent', {get() { return text + this.children.map(c => c.textContent).join(''); }, set(v) { text = String(v); this.children = []; }});
    Object.defineProperty(node, 'innerHTML', {set() { text = ''; this.children = []; }});
    for (const child of [children].flat(Infinity)) node.appendChild(child);
    return node;
  }
  body = el('body');
  const uiField = spec => {
    const input = spec.type === 'select'
      ? el('select', {value: spec.value ?? ''}, (spec.options || []).map(o => el('option', {value: o.value, text: o.label})))
      : el(spec.type === 'textarea' ? 'textarea' : 'input', {value: spec.value ?? ''});
    const wrap = el('div', {class: 'ui-field'}, [el('label', {text: spec.label}), input, spec.hint ? el('span', {class: 'ui-field-hint', text: spec.hint}) : null]);
    return {el: wrap, input, get: () => String(input.value).trim(), set: v => { input.value = v; }, validate: () => true, focus() {},
      setError: m => { wrap.error = m; }};
  };
  const context = vm.createContext({
    el, uiField, document: {body, documentElement: {clientWidth: 1000}, addEventListener() {}, removeEventListener() {}},
    bl: value => value[lang], idpSession: session ?? null, operateTenant: '',
    deviceKey: v => String(v ?? '').trim().toLowerCase(),
    byDeviceIdentity: (rows, field) => Object.fromEntries((rows || []).map(r => [String(r[field || 'device_identity']).toLowerCase(), r])),
    uiBadge: text => el('span', {text}), setTimeout: fn => fn(),
    uiState: (host, state, message, action) => { states.push({state, message, action}); host.innerHTML = ''; host.appendChild(el('div', {text: message || ''})); },
    freshRender: host => { const seq = host.seq = (host.seq || 0) + 1; return () => host.seq === seq; },
    apiFetch: async (...args) => { calls.push(args); return reply(...args); },
    uiConfirm: async spec => { confirmations.push(spec); return true; },
    uiToast: (message, kind) => toasts.push({message, kind}),
    window: {dsseFormatTime: s => s, innerHeight: 800, addEventListener() {}, removeEventListener() {}},
  });
  vm.runInContext(source, context);
  const host = el('div'); body.appendChild(host); host.__deviceAdmissionMessages = el('div'); body.appendChild(host.__deviceAdmissionMessages);
  return {context, body, host, calls, toasts, states, confirmations, el};
}

const inventory = (devices) => ({schema_version: 'admin_enrolled_inventory.v1', tenant_id: 'tenant-a', unassigned: 0, devices});
const transport = {schema_version: 'admin_transport_admission.v1', tenant_id: 'tenant-a', revoked_identities: [], withheld_unattributable: 0};
const listReply = (devices, extra = {}) => (method, path) => {
  if (path.startsWith('/admin/enrolled-devices')) return {ok: true, status: 200, body: inventory(devices)};
  if (path.startsWith('/admin/transport-admission')) return {ok: true, status: 200, body: transport};
  if (path.startsWith('/admin/risk-signals')) return {ok: true, status: 200, body: {entity_type: 'device', tenant_id: 'tenant-a', high_risk: {}, withheld_unattributable: 0}};
  if (path === '/admin/device-runtime' && extra.runtime) return {ok: true, status: 200, body: {schema_version: 'admin_device_runtime.v1', fleet_wide: true, devices: extra.runtime}};
  if (path.startsWith('/admin/steer-exclusions/observed') && extra.observed) return extra.observed(path);
  if (path === '/admin/agent/device-updates' && extra.updates) return {ok: true, status: 200, body: extra.updates};
  return {ok: false, status: 503, body: {}};
};
const buttons = node => node.querySelectorAll('button').map(b => b.textContent);
const device = {identity: 'laptop-1', enabled: true, admissionContext: {tenant: 'tenant-a', selection: ''}};

test('a refused Block says why and that nothing changed, in the reader\'s words', async () => {
  for (const lang of ['en', 'ja']) {
    const f = fixture({lang, reply: () => ({ok: false, status: 403, body: {error: 'admin permission admin.endpoints.write is required'}})});
    f.context.renderList = async () => {};
    await f.context.changeDeviceAdmission(device, f.host, false);
    assert.equal(f.calls.length, 1, 'no inventory write after a refusal');
    const notice = f.host.__deviceAdmissionNotices.get('laptop-1').textContent;
    if (lang === 'ja') {
      assert.match(notice, /この操作をする権限がありません。何も変更していません。/);
      assert.doesNotMatch(notice, /admin\.endpoints\.write|HTTP|Error|反映されている可能性/);
    } else {
      assert.match(notice, /admin permission admin\.endpoints\.write is required Nothing was changed\./);
      assert.doesNotMatch(notice, /may already have changed/);
    }
  }
});

test('a refusal after the connection changed says which half was applied', async () => {
  const f = fixture({lang: 'ja', reply: (method, path, body) => path.includes('/transport-admission/')
    ? {ok: true, status: 200, body: {identity: 'laptop-1', revoked: true, tenant_id: 'tenant-a'}}
    : {ok: false, status: 409, body: {error: 'conflict'}}});
  f.context.renderList = async () => {};
  await f.context.changeDeviceAdmission(device, f.host, false);
  const notice = f.host.__deviceAdmissionNotices.get('laptop-1').textContent;
  assert.match(notice, /接続の変更は反映されましたが、端末の一覧は更新できませんでした。いまの状態と合わないため、サーバーが受け付けませんでした。再読み込みして状態を確かめてください。/);
  assert.doesNotMatch(notice, /conflict|一部だけ反映された可能性/);
});

test('the Block dialog says Block in both languages, and an allowed device is announced as allowed', async () => {
  const f = fixture({reply: (method, path, body) => path.includes('/transport-admission/')
    ? {ok: true, status: 200, body: {identity: 'laptop-1', revoked: true, restored: true, transport_revoked: false, tenant_id: 'tenant-a'}}
    : {ok: true, status: 200, body: {tenant_id: 'tenant-a', device: {identity: 'laptop-1', enabled: path.split('?')[0].endsWith('/enable')}}}});
  f.context.renderList = async () => {};
  await f.context.changeDeviceAdmission(device, f.host, false);
  assert.equal(f.confirmations[0].title, 'Block this device?');
  assert.equal(f.confirmations[0].confirmLabel, 'Block');
  await f.context.changeDeviceAdmission(device, f.host, true);
  assert.equal(f.toasts.at(-1).message, 'Device allowed: laptop-1');
});

test('a refused risk change says the risk was not changed, not that it may be applied', async () => {
  const f = fixture({lang: 'ja', reply: () => ({ok: false, status: 403, body: {error: 'admin permission admin.risk.write is required'}})});
  f.context.renderList = async () => {};
  await f.context.setDeviceRisk(device, 'high', f.host);
  const notice = f.host.__deviceRiskNotices.get('laptop-1').textContent;
  assert.match(notice, /この操作をする権限がありません。リスクは変更していません。/);
  assert.doesNotMatch(notice, /反映されている可能性|admin\.risk\.write/);
});

test('a group that still has devices is refused in words, without the server\'s "use force"', async () => {
  const f = fixture({lang: 'ja', reply: () => ({ok: false, status: 409, body: {error: 'device group still has assigned devices; reassign them first or use force'}})});
  await f.context.deleteGroup({id: 'grp_1', name: 'QA'}, f.host);
  assert.equal(f.toasts.at(-1).message, 'グループを削除できませんでした。割り当てられている端末があります。先に「端末」タブで、端末をほかのグループに割り当ててください。');
});

test('a group name already taken is said in words', async () => {
  const f = fixture({lang: 'ja', reply: () => ({ok: false, status: 409, body: {error: 'a group named "QA" already exists'}})});
  f.context.openCreateGroupForm(() => {});
  await f.body.querySelectorAll('button').find(b => b.textContent === 'グループを作成').fire('click');
  assert.equal(f.toasts.at(-1).message, 'グループを作成できませんでした。同じ名前のグループがすでにあります。');
});

test('read-only roles see no buttons the server refuses them; administrators and operators in a tenant do', async () => {
  const roles = {
    analyst: {roles: ['analyst'], permissions: ['admin.enrollment.read', 'admin.endpoints.read', 'admin.steering.read', 'admin.risk.read']},
    admin: {roles: ['admin'], permissions: ['admin.enrollment.read', 'admin.enrollment.write', 'admin.endpoints.read', 'admin.endpoints.write', 'admin.risk.read', 'admin.risk.write', 'admin.agents.write']},
    operator: {roles: ['super_admin'], permissions: ['admin.tenant.admin', 'admin.state.read']},
  };
  const updates = {devices: [{device_id: 'laptop-1', state: 'failed', retryable: true, target_version: '0.5.2'}], offering: {macos: '0.5.2'}};
  for (const [who, session] of Object.entries(roles)) {
    const f = fixture({session, reply: listReply([{identity: 'laptop-1', enabled: true}], {updates})});
    if (who === 'operator') f.context.operateTenant = 'tenant-a';
    await f.context.renderList(f.host);
    const row = f.host.querySelectorAll('[data-device-identity]')[0];
    const seen = buttons(row);
    if (who === 'analyst') assert.deepEqual(seen, [], who);
    else assert.deepEqual(seen, ['Try again', 'Block', '⋯'], who);
  }
  // The groups tab and the page head follow the same rule.
  const reader = fixture({session: roles.analyst, reply: () => ({ok: true, status: 200, body: {groups: [{id: 'g', name: 'QA', device_count: 1}]}})});
  await reader.context.renderGroupsList(reader.host);
  assert.deepEqual(buttons(reader.host), []);
  assert.ok(!reader.host.querySelectorAll('th').some(th => th.textContent === 'Actions'));
  const page = fixture({session: roles.analyst, reply: listReply([])});
  const content = page.el('div'); page.body.appendChild(content);
  page.context.renderDevicesTab(content);
  assert.ok(!buttons(content).includes('+ Add device'));
});

test('a reader who may set risk but not enrol gets only the risk choices', async () => {
  const f = fixture({session: {roles: ['custom'], permissions: ['admin.risk.read', 'admin.risk.write', 'admin.enrollment.read', 'admin.endpoints.read']},
    reply: listReply([{identity: 'laptop-1', enabled: true}])});
  await f.context.renderList(f.host);
  const row = f.host.querySelectorAll('[data-device-identity]')[0];
  await row.querySelectorAll('button').find(b => b.textContent === '⋯').fire('click');
  const items = buttons(f.host).filter(t => t !== '⋯');
  assert.ok(items.every(t => t.includes('Risk:')), items.join(', '));
  assert.equal(items.length, 4);
});

test('an empty list says how a device gets here, not that adding one lets it connect', async () => {
  for (const lang of ['en', 'ja']) {
    const f = fixture({lang, reply: listReply([])});
    await f.context.renderList(f.host);
    const empty = f.states.find(s => s.state === 'empty').message;
    if (lang === 'ja') assert.equal(empty, '端末はまだありません。「登録トークン」で発行したトークンで端末を登録すると、ここに表示されます。');
    else assert.doesNotMatch(empty, /allow it to connect/);
  }
});

test('group hints name what a group decides, and captive portal tuning is not among them', () => {
  for (const lang of ['en', 'ja']) {
    const f = fixture({lang, reply: () => ({ok: false, status: 503})});
    f.context.openEnrollForm(f.el('div'));
    const hint = f.body.querySelectorAll('span').find(s => s.attributes.class === 'ui-field-hint' && /group|グループ/.test(s.textContent)).textContent;
    assert.doesNotMatch(hint, /captive|キャプティブ/);
    if (lang === 'ja') assert.equal(hint, 'グループごとに決めたステアリングの除外、エージェントの配布の順番、リスクが、この端末に適用されます。あとから変更できます。');
  }
  assert.doesNotMatch(source, /captive-tuning|キャプティブポータルの調整/);
});

test('the add form offers the tenant\'s groups to choose from, not a free-text name', async () => {
  const registry = {schema_version: 'admin_device_group_registry.v1', tenant_id: 'tenant-a', groups: [{id: 'g1', name: 'Finance'}, {id: 'g2', name: 'QA'}]};
  const f = fixture({reply: (method, path) => method === 'GET' ? {ok: true, status: 200, body: registry} : {ok: true, status: 200, body: {}}});
  f.context.renderDevicesView = () => {};
  f.context.openEnrollForm(f.el('div'));
  await new Promise(setImmediate);
  const select = f.body.querySelectorAll('select')[0];
  assert.deepEqual(select.children.map(o => o.attributes.value), ['', 'Finance', 'QA']);
  assert.equal(f.calls[0][1], '/admin/device-groups');
  assert.equal(f.calls[0][3], 'control');
  select.value = 'QA';
  f.body.querySelectorAll('input')[0].value = 'laptop-9';
  await f.body.querySelectorAll('button').find(b => b.textContent === 'Add device').fire('click');
  assert.equal(f.calls.at(-1)[2].group, 'QA');
  // Groups that cannot be read leave only "no group", and say so.
  const g = fixture({lang: 'ja', reply: () => ({ok: false, status: 503})});
  g.context.openEnrollForm(g.el('div'));
  await new Promise(setImmediate);
  assert.deepEqual(g.body.querySelectorAll('select')[0].children.map(o => o.attributes.value), ['']);
  assert.match(g.body.textContent, /端末グループを読み込めませんでした。グループは、端末を追加したあとで割り当ててください。/);
});

test('certificate days are counted from now, not from when the device last presented it', () => {
  const f = fixture({lang: 'ja', reply: () => ({})});
  const now = Date.parse('2026-12-12T00:00:00Z');
  const cell = f.context.deviceCertCell({not_after: '2026-12-22T00:00:00Z', renews_at: '2026-12-15T00:00:00Z',
    days_left: 40, renews_in_days: 33, expired: false, last_seen_at: '2026-11-12T00:00:00Z'}, now);
  assert.match(cell.textContent, /残り10日/);
  assert.match(cell.textContent, /3日後に更新/);
  const due = f.context.deviceCertCell({not_after: '2026-12-22T00:00:00Z', renews_at: '2026-12-01T00:00:00Z', days_left: 40, renews_in_days: 3}, now);
  assert.match(due.textContent, /更新の時期です/);
  const gone = f.context.deviceCertCell({not_after: '2026-12-01T00:00:00Z', days_left: 30, expired: false}, now);
  assert.match(gone.textContent, /期限切れ/);
});

test('Show all clears the search as well as the count and the status', async () => {
  const f = fixture({reply: listReply([{identity: 'alpha', enabled: true}, {identity: 'beta', enabled: true}])});
  const content = f.el('div'); f.body.appendChild(content);
  f.context.renderDevicesTab(content);
  await new Promise(setImmediate);
  const search = content.querySelectorAll('input')[0];
  search.value = 'alpha'; await search.fire('input'); await new Promise(setImmediate);
  const listHost = content.children.at(-1);
  assert.equal(listHost.querySelectorAll('[data-device-identity]').length, 1);
  await listHost.querySelectorAll('button').find(b => b.textContent === 'Show all').click();
  assert.equal(search.value, '');
  assert.equal(listHost.querySelectorAll('[data-device-identity]').length, 2);
});

test('the note written when a device was added is shown on its row', async () => {
  const f = fixture({reply: listReply([{identity: 'laptop-1', enabled: true, note: 'Finance, desk 4'}])});
  await f.context.renderList(f.host);
  assert.match(f.host.querySelectorAll('[data-device-identity]')[0].textContent, /Finance, desk 4/);
});

test('reports past the first page are read, so those devices are not shown as not reporting', async () => {
  const now = new Date().toISOString();
  const page = (ids, next) => ({ok: true, status: 200, body: {observed: ids.map(id => ({device_identity: id, posture: 'steering', reported_at: now})), next_cursor: next, total_estimate: 2}});
  const f = fixture({reply: listReply([{identity: 'first', enabled: true}, {identity: 'second', enabled: true}], {
    runtime: {first: {}, second: {}},
    observed: path => path.includes('cursor=two') ? page(['second'], '') : page(['first'], 'two'),
  })});
  await f.context.renderList(f.host);
  const rows = f.host.querySelectorAll('[data-device-identity]');
  assert.deepEqual(rows.map(r => /Steering/.test(r.children[1].textContent)), [true, true]);
  assert.equal(f.calls.filter(c => c[1].startsWith('/admin/steer-exclusions/observed')).length, 2);
});

test('the server\'s reasons for offering no release are said in Japanese', () => {
  const f = fixture({lang: 'ja', reply: () => ({})});
  const st = {signals: []};
  f.context.applyUpdateState(st, {state: 'no_release', reason: 'no release is published for windows'});
  assert.equal(st.signals[0].title, 'Windows 向けのバージョンは公開されていません。');
  const unknown = {signals: []};
  f.context.applyUpdateState(unknown, {state: 'no_release', reason: "this control plane does not know this device's platform, so it cannot tell which release applies to it"});
  assert.equal(unknown.signals[0].title, 'この端末の OS が分からないため、どのバージョンを配布するか決められません。');
});

test('renaming a group says what moved with the name, and no longer warns that anything keeps the old one', async () => {
  const f = fixture({lang: 'ja', reply: () => ({ok: true, status: 200, body: {group: {id: 'g1', name: 'QA-2'}, reassigned_devices: 3,
    renamed_steer_exclusions: ['ex-1', 'ex-2'], renamed_rollout_waves: 1, renamed_incoming_exceptions: ['in-1']}})});
  f.context.openEditGroupForm({id: 'g1', name: 'QA', description: '', risk: ''}, () => {});
  assert.ok(!f.body.querySelectorAll('div').some(n => /ui-callout-warn/.test(n.attributes.class || '')), 'no warning');
  assert.doesNotMatch(f.body.textContent, /古い名前のまま/);
  assert.match(f.body.textContent, /ステアリングの除外・配布の順番・「サーバーから端末への接続」の例外も、新しい名前に付け替えます/);
  assert.doesNotMatch(source, /keep the old name|古い名前のまま残り/);
  f.body.querySelectorAll('input')[0].value = 'QA-2';
  await f.body.querySelectorAll('button').find(b => b.textContent === '変更を保存').fire('click');
  assert.equal(f.toasts.at(-1).message, 'グループを保存し、端末3台、ステアリングの除外2件、配布の順番1件、「サーバーから端末への接続」の例外1件を新しい名前に付け替えました。');
});

test('a rename the rollout order cannot take is refused in words; a storage failure or a partial rename says only that it is unconfirmed', async () => {
  const cases = [
    [{ok: false, status: 409, body: {error: 'the steering exclusions and rollout waves that name this group could not be moved to its new name, so the group was not renamed: wave schedule after renaming "QA" to "QA-2": group "QA-2" appears more than once in the schedule; give it one row'}},
      'グループを保存できませんでした。新しい名前は、「エージェントの配布」の「配布の順番」にすでにあります。先に、「配布の順番」からその名前を外してください。'],
    [{ok: false, status: 503, body: {error: 'the steering exclusions and rollout waves that name this group could not be moved to its new name, so the group was not renamed: persistence failed'}},
      '反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。'],
    [{ok: false, status: 500, body: {error: 'device group "QA" was not renamed (x), and the steering exclusions and rollout waves already moved to the name "QA-2" could not all be put back (y)'}},
      '反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。'],
  ];
  for (const [answer, said] of cases) {
    const f = fixture({lang: 'ja', reply: () => answer});
    f.context.openEditGroupForm({id: 'g1', name: 'QA', description: '', risk: ''}, () => {});
    f.body.querySelectorAll('input')[0].value = 'QA-2';
    await f.body.querySelectorAll('button').find(b => b.textContent === '変更を保存').fire('click');
    assert.equal(f.toasts.at(-1).message, said, answer.status);
  }
});

test('a group that steering exclusions or the rollout order name is not deleted, and the refusal names them', async () => {
  const f = fixture({lang: 'ja', reply: () => ({ok: false, status: 409, body: {error: '2 steering exclusion(s) and 1 rollout wave(s) name this device group, and would wait for the next group given its name; change them first',
    code: 'group_in_use', steer_exclusions: ['社内 VPN', 'ex-7'], rollout_waves: ['QA'], incoming_exceptions: ['in-3']}})});
  await f.context.deleteGroup({id: 'grp_1', name: 'QA'}, f.host);
  assert.equal(f.toasts.at(-1).message, 'グループを削除できませんでした。「ステアリングの除外」の2件、「エージェントの配布」の「配布の順番」、「サーバーから端末への接続」の例外1件が、このグループを指定しています。先に、そこでこのグループの指定を外してください。');
  assert.doesNotMatch(f.toasts.at(-1).message, /ex-7|in-3|（QA）/, 'no id, and not the group\'s own name');
  const en = fixture({reply: () => ({ok: false, status: 409, body: {code: 'group_in_use', steer_exclusions: [], rollout_waves: ['QA']}})});
  await en.context.deleteGroup({id: 'grp_1', name: 'QA'}, en.host);
  assert.equal(en.toasts.at(-1).message, 'Could not delete group: the rollout order on Agent Releases (QA) name this group. Remove it there first.');
  // What names the group could not be read: nothing was deleted, and that is said, not an unknown outcome.
  const unread = fixture({lang: 'ja', reply: () => ({ok: false, status: 503, body: {error: 'what names this device group could not be read on this server, so the group was not changed; retry after storage is available'}})});
  await unread.context.deleteGroup({id: 'grp_1', name: 'QA'}, unread.host);
  assert.equal(unread.toasts.at(-1).message, 'グループを削除できませんでした。このグループを指定している設定を読み込めませんでした。しばらくしてから、もう一度試してください。');
  // The dialog names both conditions.
  assert.match(f.confirmations[0].body, /ステアリングの除外・配布の順番・「サーバーから端末への接続」の例外・未使用の登録トークンのいずれかでこのグループを指定しているときは、削除できません/);
});

test('a change that may have been applied never says it failed; a refusal with no reason is the refusal alone', async () => {
  const unknown = '反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。';
  for (const answer of [{ok: false, status: 500, body: {error: 'device group "QA" was removed on this node and the change was NOT stored durably'}}, {ok: false, status: 503, body: {}}]) {
    const f = fixture({lang: 'ja', reply: () => answer});
    await f.context.deleteGroup({id: 'grp_1', name: 'QA'}, f.host);
    await f.context.act('DELETE', '/admin/enrolled-devices/laptop-1', f.host, 'ok', 'end');
    f.context.openCreateGroupForm(() => {});
    await f.body.querySelectorAll('button').find(b => b.textContent === 'グループを作成').fire('click');
    for (const t of f.toasts) {
      assert.equal(t.message, unknown);
      assert.doesNotMatch(t.message, /できませんでした。反映/);
    }
  }
  // A lost connection is a lost answer.
  const lost = fixture({lang: 'ja', reply: () => { throw Object.assign(new TypeError('Failed to fetch')); }});
  await lost.context.deleteGroup({id: 'grp_1', name: 'QA'}, lost.host);
  assert.equal(lost.toasts.at(-1).message, unknown);
  // A refusal the screen has no words for: the act alone, without 「サーバーが受け付けませんでした。」 after it.
  const refused = fixture({lang: 'ja', reply: () => ({ok: false, status: 400, body: {error: 'something new'}})});
  await refused.context.deleteGroup({id: 'grp_1', name: 'QA'}, refused.host);
  assert.equal(refused.toasts.at(-1).message, 'グループを削除できませんでした。');
  await refused.context.act('DELETE', '/admin/enrolled-devices/laptop-1', refused.host, 'ok', '端末を削除できませんでした。');
  assert.equal(refused.toasts.at(-1).message, '端末を削除できませんでした。');
  const forbidden = fixture({lang: 'ja', reply: () => ({ok: false, status: 403, body: {error: 'admin permission admin.enrollment.write is required'}})});
  await forbidden.context.deleteGroup({id: 'grp_1', name: 'QA'}, forbidden.host);
  assert.equal(forbidden.toasts.at(-1).message, 'グループを削除できませんでした。この操作をする権限がありません。');
});

test('no group is called グループなし on every Devices control, as on Enrolment tokens', async () => {
  const f = fixture({lang: 'ja', reply: () => ({ok: false, status: 503})});
  f.context.openEnrollForm(f.el('div'));
  await new Promise(setImmediate);
  assert.deepEqual(f.body.querySelectorAll('select')[0].children.map(o => o.textContent), ['グループなし']);
  const row = fixture({lang: 'en', reply: listReply([{identity: 'laptop-1', enabled: true}])});
  await row.context.renderList(row.host);
  assert.match(row.host.querySelectorAll('[data-device-identity]')[0].textContent, /No group/);
  assert.doesNotMatch(source, /割り当てなし|"Unassigned"/);
});

test('a retry for a device that has not reported its CPU type is refused in words, in both languages', async () => {
  const refused = {ok: false, status: 409, body: {code: 'cpu_type_not_reported', error: '"laptop-1" has not reported its CPU type, so the release offered to it is not known here; ask again once it has reported an update'}};
  for (const [lang, want] of [
    ['en', 'Could not ask for a retry: This device has not reported its CPU type yet, so the version for it is not known. Ask again after the device reports an update.'],
    ['ja', 'もう一度試すよう依頼できませんでした。この端末は、プロセッサーの種類（Apple シリコンか Intel かなど）をまだ報告していないため、どのバージョンを試すか決められません。端末が更新の結果を報告してから、もう一度依頼してください。'],
  ]) {
    const f = fixture({lang, reply: () => refused});
    f.context.renderList = async () => { throw new Error('nothing changed, so nothing is reloaded'); };
    await f.context.retryDeviceUpdate(device, {target_version: '0.5.2'}, f.host);
    assert.equal(f.calls.length, 1);
    assert.deepEqual(f.toasts.at(-1), {message: want, kind: 'err'});
  }
  // Another refusal keeps the server's own reason.
  const f = fixture({lang: 'ja', reply: () => ({ok: false, status: 409, body: {error: '"0.5.9" is not the release this deployment offers this device'}})});
  await f.context.retryDeviceUpdate(device, {target_version: '0.5.9'}, f.host);
  assert.equal(f.toasts.at(-1).message, 'もう一度試すよう依頼できませんでした。いまの状態と合わないため、サーバーが受け付けませんでした。');
});
