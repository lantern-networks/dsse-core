// 0.5.3, found by reading every help page against its screen.
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

const read = (f) => readFileSync(new URL('./' + f, import.meta.url), 'utf8');
const el = (tag, props = {}, children = []) => ({tag, props: props || {}, children: [children].flat(9).filter(Boolean), style: {},
  appendChild(x) { this.children.push(x); return x; }, querySelectorAll() { return []; }, set innerHTML(v) { this.children = []; }});
const text = (n) => n == null ? '' : [n.props?.text || n.t || '', ...(n.children || []).map(text)].join(' ').replace(/\s+/g, ' ').trim();
function load(files, lang, extra = {}) {
  const c = vm.createContext({bl: (b) => b[lang], el, uiBadge: (label) => el('span', {text: label}), document: {createTextNode: (t) => ({t})}, window: {}, ...extra});
  for (const f of files) vm.runInContext(read(f), c);
  return c;
}

test('a rule whose service is gone says what it still does: an allow nothing, a restriction every port', () => {
  const c = load(['rules.js'], 'ja', {statusBadge: () => el('span')});
  const said = (access) => text(c.statusCellFor({service_unresolved: true, action: {access}}, true));
  assert.match(said('allow'), /どの通信にも一致しません/);
  for (const access of ['deny', 'authenticate']) assert.match(said(access), /すべてのポートに適用されます/);
});

test('the browser mark is on Connector Access rules only', () => {
  assert.match(read('rules.js'), /plane === "east_west" && ruleAllowsAgentless\(r\)/);
});

test('who may only read sites sees no button the server refuses', () => {
  const may = (idpSession, extra = {}) => load(['sites.js'], 'en', {idpSession, ...extra}).siteMayWrite();
  assert.equal(may({permissions: ['admin.connectors.read']}), false);
  assert.equal(may({permissions: ['admin.connectors.write']}), true);
  assert.equal(may({permissions: ['*']}), true);
  assert.equal(may({permissions: []}, {signedInAsOperator: () => true, operateTenant: 't'}), true);
  assert.equal(may({permissions: []}, {signedInAsOperator: () => true, operateTenant: ''}), false);
  const src = read('sites.js');
  for (const act of ['renameConnector(id, c.name, host)', 'removeConnector(id, c.name || id, host)', 'openSiteForm(host, s)', 'showEnrollmentCommand(sid, s.name, host)', 'deleteSite(sid, s.name, null, host)'])
    assert.match(src.split('\n').find((l) => l.includes('=> ' + act)), /siteMayWrite\(\)/, act);
});

test('a site\'s networks are listed without controls for who may only read', async () => {
  for (const [permissions, buttons] of [[['admin.connectors.read'], 0], [['admin.connectors.write'], 3]]) {
    const made = [];
    const make = (tag, props, children) => { const n = el(tag, props, children); n.addEventListener = () => {}; if (tag === 'button') made.push(n); return n; };
    const c = load(['sites.js'], 'en', {el: make, idpSession: {permissions}, freshRender: () => () => true, uiState() {}});
    c.loadSiteNetworkData = async () => ({rows: [{fqdn: 'wiki.corp'}], catalog: [{id: 'n', name: 'Office'}], conns: []});
    const body = make('div');
    await c.renderSiteNetworks(body, 's', make('div'));
    assert.match(text(body), /wiki\.corp/);
    assert.equal(made.length, buttons);
  }
});

test('an exception\'s expiry is the day it was given, in every time zone', () => {
  const asked = [];
  const c = load(['incoming.js'], 'en', {window: {dsseFormatTime: (at, o) => { asked.push(o.timeZone || 'tenant'); return at; }}});
  c.incomingExpiryDay('2027-01-01T00:00:00Z'); c.incomingExpiryDay('2027-01-01T09:30:00Z');
  assert.deepEqual(asked, ['UTC', 'tenant']);
  assert.equal(c.incomingExpiryDay(''), '—');
  const src = read('incoming.js');
  assert.match(src, /"業務の責任者" \}\), required: true/); assert.match(src, /type: "date", required: true/);
});

test('the actions of an elevation open on the tenant\'s days', () => {
  let opened = '';
  const c = load(['logsaudit.js', 'operatoraccess.js'], 'ja', {window: {dsseTenantTimezone: 'Asia/Tokyo'}, renderGroup: (g) => { opened = g; }});
  c.operatorAccessOpenAudit({started_at: '2026-12-20T23:30:00Z', ended_at: '2026-12-21T00:10:00Z'}); // 08:30 to 09:10 on the 21st in Japan
  const f = vm.runInContext('_laFilters', c);
  assert.deepEqual({...f}, {_from: '2026-12-21', from: '2026-12-20T15:00:00.000Z', _to: '2026-12-21', to: '2026-12-21T14:59:59.999Z'});
  assert.equal(opened, 'audit');
});
