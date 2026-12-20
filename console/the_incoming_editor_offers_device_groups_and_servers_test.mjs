import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// Found on the help walk (2026-12-14): the Incoming Connections screen had no "?", its destination offered the
// built-in SaaS destination groups by raw id, its source offered wildcard domains, and its hint named a state
// badge instead of the button.
const source = readFileSync(new URL('./incoming.js', import.meta.url), 'utf8');

function screen(extra = {}) {
  const made = [];
  const node = (tag, attrs = {}, children = []) => {
    const n = {tag, ...attrs, children: (Array.isArray(children) ? children : [children]).filter(Boolean),
      appendChild(c) { this.children.push(c); }, addEventListener(_e, fn) { n.click = fn; }};
    made.push(n);
    return n;
  };
  const context = vm.createContext({
    bl: x => x.en, el: node, uiBadge: t => node('badge', {text: t}), uiState: () => {}, freshRender: () => () => true,
    idpSession: {permissions: ['*']}, window: {dsseFormatTime: v => v}, ...extra,
  });
  vm.runInContext(source, context);
  return {context, made, node};
}

test('the "?" is put beside the title on every drawing, including a redraw', async () => {
  const helped = [];
  const {context, node} = screen({
    attachHelpLink: (content, id) => helped.push({content, id, title: content.children[0]}),
    apiFetch: async (_m, path) => path === '/admin/server-initiated'
      ? {ok: true, status: 200, body: {server_initiated_enabled: false}}
      : {ok: true, status: 200, body: {schema_version: 'admin_legacy_exceptions.v1', exceptions: []}},
  });
  const content = node('main');
  await context.renderIncomingView(content);
  await context.renderIncomingView(content);
  assert.equal(helped.length, 2);
  assert.ok(helped.every(h => h.id === 'serverinit' && h.content === content));
  assert.ok(helped.every(h => h.title && h.title.class === 'ui-view-head'), 'the title is drawn before the "?" is asked for');
});

test('the source offers servers with an address, never built-in wildcard domains, devices or connectors', () => {
  const {context} = screen();
  const got = context.incomingSourceServers([
    {id: 'a', alias: 'file server', address: '10.0.0.5'},
    {id: 'b', alias: 'branch', address: '10.1.0.0/16', kind: 'network'},
    {id: 'c', alias: '*.anthropic.com', address: '*.anthropic.com', built_in: true},
    {id: 'd', alias: 'wild', address: '*.corp.example'},
    {id: 'e', alias: 'laptop', address: '10.0.0.9', kind: 'steered_device'},
    {id: 'f', alias: 'connector', address: '10.0.0.10', connector: true},
    {id: 'g', alias: 'no address', address: ''},
  ]).map(e => e.id);
  assert.deepEqual(got, ['a', 'b']);
});

test('the destination offers the organization\'s device groups by name, not the catalog\'s groups', async () => {
  const fields = {};
  const {context} = screen({
    catalogIndex: async () => ({endpoints: [], services: [], groups: [{id: 'grp-1', alias: 'alibaba_qwen', built_in: true}]}),
    apiFetch: async (_m, path) => {
      assert.equal(path, '/admin/device-groups');
      return {ok: true, status: 200, body: {groups: [{id: 'dg-1', name: 'Finance laptops'}, {id: 'dg-2', name: 'Kiosks'}]}};
    },
    uiField: o => { fields[o.name] = o; return {el: {querySelector: () => ({setAttribute() {}})}, get: () => o.value, validate: () => true, focus() {}}; },
    uiModal: () => ({close() {}}), uiToast() {},
  });
  await context.openExceptionForm({});
  assert.equal(JSON.stringify(fields.grp.options.map(o => o.value)), JSON.stringify(['', 'Finance laptops', 'Kiosks']));
  assert.ok(!fields.grp.options.some(o => o.value === 'alibaba_qwen'));
});

test('an unreadable device group list does not open an editor with no groups', async () => {
  const toasts = [];
  const {context} = screen({
    catalogIndex: async () => ({endpoints: [], services: [], groups: []}),
    apiFetch: async () => ({ok: false, status: 503, body: {}}),
    uiField: () => { throw new Error('editor opened'); }, uiToast: t => toasts.push(t),
  });
  await context.openExceptionForm({});
  assert.match(toasts[0], /device groups could not be read/);
});

test('the hint names the button the administrator presses', () => {
  assert.match(source, /After you choose \\"Apply exceptions\\"/);
  assert.match(source, /「例外を適用」を選ぶと、登録した例外が、Windows の各端末で/);
  assert.doesNotMatch(source, /「適用する」にすると/);
  assert.doesNotMatch(source, /When this is on, the exceptions are prepared/);
});
