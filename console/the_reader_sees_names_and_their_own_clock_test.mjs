import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

// The 0.5.1 walk of the operator's screens: the header read "tenant_default", the setup checklist read
// "from region-b/node-b (control plane)" on every row, a Japanese screen printed dates in English, and the operator's
// own clock could not be set, so every operator screen read UTC.
const app = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
function slice(src, start) {
  const at = src.indexOf(start);
  assert.ok(at >= 0, start);
  let depth = 0, i = src.indexOf('{', at);
  for (; i < src.length; i++) { if (src[i] === '{') depth++; else if (src[i] === '}' && --depth === 0) break; }
  return src.slice(at, i + 1);
}

test('times are written in the Console language, not the browser\'s', () => {
  const at = '2026-12-10T23:47:23Z';
  for (const [lang, want, seconds] of [['ja', '2026年12月11日 8:47 JST', '2026年12月11日 8:47:23 JST'], ['en', '11 Dec 2026, 08:47 GMT+9', '11 Dec 2026, 08:47:23 GMT+9']]) {
    const context = vm.createContext({window: {dsseTenantTimezone: 'Asia/Tokyo'}, lang});
    vm.runInContext(slice(app, 'window.dsseFormatTime = function') + ';', context);
    assert.equal(context.window.dsseFormatTime(at), want, 'to the minute by default');
    assert.equal(context.window.dsseFormatTime(at, {second: '2-digit'}), seconds, 'seconds where a log needs them');
  }
});

test('the header names the organization, never its internal id', () => {
  const run = (body, operateTenant, operator) => {
    const context = vm.createContext({operateTenant, bl: x => x.en, signedInAsOperator: () => operator});
    vm.runInContext(slice(app, 'function organizationNameForScreen(body)'), context);
    return context.organizationNameForScreen(body);
  };
  assert.equal(run({tenant_id: 'tenant_default', display_name: 'tenant_default'}, '', true), 'Your organization');
  assert.equal(run({tenant_id: 'tenant_default'}, '', true), 'Your organization');
  assert.equal(run({tenant_id: 'tenant_a', display_name: 'Sample Corp'}, 'tenant_a', true), 'Sample Corp');
  assert.equal(run({tenant_id: 'tenant_a', display_name: 'tenant_a'}, 'tenant_a', true), 'Unnamed tenant');
  assert.equal(run(null, 'tenant_a', true), 'Unnamed tenant');
  assert.doesNotMatch(app.slice(app.indexOf('async function renderTenantIndicator'), app.indexOf('function organizationNameForScreen')),
    /display_name \|\| r\.body\.tenant_id/);
});

test('the operator can reach their own organization\'s settings, where its clock is set', () => {
  const start = app.indexOf('const OPERATOR_NAV_SECTIONS = [');
  const sections = app.slice(start, app.indexOf('\n];', start));
  assert.match(sections, /"tenant-settings"/);
});

test('the setup checklist keeps which server answered on hover, not on the screen', async () => {
  const node = (tag, attrs = {}, children = []) => ({tag, ...attrs, children: [].concat(children || []).filter(Boolean),
    appendChild(c) { this.children.push(c); }, set innerHTML(v) { this.children = []; }});
  const text = n => [n.text || ''].concat((n.children || []).map(text)).join(' ');
  const titles = n => [n.title || ''].concat((n.children || []).map(titles)).join(' ');
  const context = vm.createContext({bl: x => x.en, el: node, uiBadge: t => node('badge', {text: t}), uiState() {}, freshRender: () => () => true,
    document: {createTextNode: t => ({text: t})}, enterTenantAndOpen() {}});
  vm.runInContext(readFileSync(new URL('./organizationsetup.js', import.meta.url), 'utf8'), context);
  const answer = measured => ({tenant_id: 't1', measured_on: measured, items: [
    {key: 'policy', state: 'done', values: {count: 2}}, {key: 'device_identity', state: 'not_here'}]});
  context.apiFetch = async (m, p, b, plane) => (plane === 'control' ? {ok: true, body: answer('region-b/node-b (control plane)')} : {ok: false, status: 502});
  const host = node('div');
  context.renderOrganizationSetup(host, 't1', () => {});
  await new Promise(r => setTimeout(r, 0));
  const shown = text(host);
  assert.doesNotMatch(shown, /region-b|node-b|control plane|Edge|from /);
  assert.match(shown, /Some items could not be read/);
  assert.match(titles(host), /region-b\/node-b/);
});
