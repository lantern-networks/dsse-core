// The Overview counts devices by state; each state opens Devices narrowed to the devices in it (0.5.2). It opened
// Devices unfiltered, and the reader had to find the same devices again. Devices offers a count for every state the
// Overview shows, so each one has somewhere to land.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = (f) => readFileSync(new URL(f, import.meta.url), 'utf8');
const now = () => new Date().toISOString();
const old = () => new Date(Date.now() - 60 * 60 * 1000).toISOString();
const observed = () => [
  ['steer', { posture: 'steering', reported_at: now() }],
  ['stop', { posture: 'stopped', reported_at: now() }],
  ['dark', { posture: 'dark', reported_at: now() }],
  ['captive', { posture: 'captive_onboarding', reported_at: now() }],
  ['broken', { posture: 'error', reported_at: now() }],
  ['open', { posture: 'disarmed', reported_at: now() }],
  ['silent-open', { posture: 'steering', fail_open_configured: true, reported_at: old() }],
  ['silent-closed', { posture: 'steering', reported_at: old() }],
];

test('each device state on the Overview opens Devices narrowed to that state', async () => {
  const nodes = [], opened = [];
  const el = (tag, attrs = {}, children = []) => { const n = { tag, ...attrs, children: [children].flat(Infinity), appendChild(c) { this.children.push(c); } }; nodes.push(n); return n; };
  const svg = () => ({ setAttribute() {}, appendChild() {}, style: {} });
  const context = vm.createContext({ el, bl: (v) => v.en, document: { createTextNode: (v) => v, createElementNS: svg },
    renderGroup: (g) => opened.push(g),
    apiFetch: async (_, path) => {
      if (path === '/admin/enrolled-devices') return { ok: true, body: { devices: [...observed().map(([id]) => ({ identity: id, enabled: true })), { identity: 'off', enabled: false }] } };
      if (path.startsWith('/admin/steer-exclusions/observed')) return { ok: true, body: { observed: observed().map(([id, o]) => ({ device_identity: id, ...o })) } };
      return { ok: true, body: {} };
    } });
  vm.runInContext(source('./ui.js'), context);
  vm.runInContext(source('./devices.js'), context);
  vm.runInContext(source('./overview.js'), context);
  context.el = el;
  await context.ovLoadDevices({ innerHTML: '', children: [], appendChild(c) { this.children.push(c); } }, () => {});
  const want = { 'Steering': 'steering', 'Fail-open engaged': 'failopen', 'Not reporting (set to pass traffic)': 'offlineFailOpen',
    'Not reporting': 'offline', 'Blocked': 'blocked', 'Blocked (dark)': 'dark', 'Captive onboarding': 'captive', 'Stopped': 'stopped', 'Agent error': 'error' };
  const legend = nodes.filter((n) => n.class === 'ov-metric' && n.children.length === 3);
  assert.deepEqual(legend.map((n) => n.children[1]), Object.keys(want));
  for (const row of legend) {
    vm.runInContext('_devicesState.search = "x"; _devicesState.filter = "enabled"; _devicesState.tab = "groups";', context);
    assert.equal(typeof row.onClick, 'function', row.children[1] + ' opens nothing');
    row.onClick();
    assert.equal(opened.at(-1), 'enrolled');
    assert.deepEqual(JSON.parse(vm.runInContext('JSON.stringify(_devicesState)', context)),
      { search: '', filter: 'all', tab: 'devices', fleet: want[row.children[1]] }, row.children[1]);
  }
  // The coloured bar opens the same.
  const segments = nodes.filter((n) => n.tag === 'span' && typeof n.title === 'string' && typeof n.onClick === 'function');
  segments.find((n) => n.title === 'Stopped').onClick();
  assert.equal(vm.runInContext('_devicesState.fleet', context), 'stopped');
  // "Open Devices" still opens the list as it is.
  const before = opened.length;
  context.ovGoto('devices');
  assert.equal(opened.length, before + 1);
  assert.equal(vm.runInContext('_devicesState.fleet', context), 'stopped');
});

function devicesScreen() {
  function el(tag, attrs = {}, children = []) {
    let text = attrs.text || '';
    const node = { tag, style: {}, attributes: { ...attrs }, children: [], disabled: false,
      appendChild(child) { if (child) { this.children.push(child); child.parentNode = this; } return child; },
      setAttribute(name, value) { this.attributes[name] = value; }, getAttribute(name) { return this.attributes[name] ?? null; },
      querySelectorAll(selector) {
        return this.children.flatMap((child) => [child, ...child.querySelectorAll('*')])
          .filter((c) => selector === '*' || (selector.startsWith('[') ? Object.hasOwn(c.attributes, selector.slice(1, -1)) : c.tag === selector));
      },
      querySelector(selector) { return this.querySelectorAll(selector)[0] || null; },
      addEventListener() {}, remove() {},
    };
    Object.defineProperty(node, 'isConnected', { get() { return true; } });
    Object.defineProperty(node, 'textContent', { get() { return text + this.children.map((c) => c.textContent).join(''); }, set(v) { text = String(v); this.children = []; } });
    Object.defineProperty(node, 'innerHTML', { set() { node.textContent = ''; } });
    for (const child of [children].flat(Infinity)) node.appendChild(child);
    return node;
  }
  const devices = [...observed().map(([id]) => ({ identity: id, enabled: true }))];
  const context = vm.createContext({ el, document: { addEventListener() {}, removeEventListener() {} }, bl: (v) => v.en,
    deviceKey: (v) => String(v).toLowerCase(), uiBadge: (text) => el('span', { text }),
    riskRank: (v) => ['none', 'medium', 'high', 'critical'].indexOf(v), riskMax: (a) => a,
    setTimeout: (fn) => fn(), uiState() {}, freshRender: () => () => true, fmtAgo: () => '1h',
    byDeviceIdentity: (rows) => Object.fromEntries(rows.map((r) => [String(r.device_identity || r.identity).toLowerCase(), r])),
    apiFetch: async (method, path) => {
      if (path === '/admin/enrolled-devices') return { ok: true, body: { schema_version: 'admin_enrolled_inventory.v1', tenant_id: 'tenant-a', unassigned: 0, devices } };
      if (path === '/admin/transport-admission?expected_tenant_id=tenant-a') return { ok: true, body: { schema_version: 'admin_transport_admission.v1', tenant_id: 'tenant-a', revoked_identities: [], withheld_unattributable: 0 } };
      if (path === '/admin/device-runtime') return { ok: true, body: { schema_version: 'admin_device_runtime.v1', fleet_wide: true, devices: {} } };
      if (path.startsWith('/admin/steer-exclusions/observed')) return { ok: true, body: { observed: observed().map(([id, o]) => ({ device_identity: id, ...o })) } };
      return { ok: false, status: 503 };
    } });
  vm.runInContext(source('./devices.js'), context);
  const host = el('div'); host.__deviceAdmissionMessages = el('div');
  return { context, host };
}

test('Devices lists only the devices in the state it was opened for, and counts every state the Overview does', async () => {
  for (const [key, ids] of [['stopped', ['stop']], ['dark', ['dark']], ['captive', ['captive']], ['error', ['broken']],
    ['steering', ['steer']], ['failopen', ['open']], ['offlineFailOpen', ['silent-open']], ['offline', ['silent-closed']]]) {
    const { context, host } = devicesScreen();
    context.devicesOpenInState(key);
    await context.renderList(host);
    const rows = host.querySelectorAll('[data-device-identity]').map((r) => r.getAttribute('data-device-identity'));
    assert.deepEqual(rows, ids, key);
    const active = host.querySelectorAll('div').filter((n) => n.attributes.class === 'dev-stat is-active');
    assert.equal(active.length, 1, key + ': the count it was opened for is the one marked');
  }
  const { context, host } = devicesScreen();
  context.devicesOpenInState('all');
  await context.renderList(host);
  const labels = host.querySelectorAll('div').filter((n) => n.attributes.class === 'dev-lbl').map((n) => n.textContent);
  for (const label of ['blocked (dark)', 'captive onboarding', 'stopped', 'agent error']) assert.ok(labels.includes(label), label + ' is not counted: ' + labels.join(' | '));
  assert.ok(!labels.includes('unknown'), 'a state no device is in is not offered');
});
