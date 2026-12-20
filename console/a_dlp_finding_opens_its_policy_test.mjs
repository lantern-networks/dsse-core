// A DLP finding's policy opens that policy (0.5.2). The finding named the policy that caught it, and the reader had
// to find it again on DLP Policies. The name is a link to its editor there; a policy that is gone, or whose name
// could not be read, stays as words.
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

const findingsSource = readFileSync(new URL('./dlpfindings.js', import.meta.url), 'utf8');
const policiesSource = readFileSync(new URL('./dlppolicies.js', import.meta.url), 'utf8');
const librarySource = readFileSync(new URL('./dlplibrary.js', import.meta.url), 'utf8');
const ok = (body) => ({ok: true, status: 200, body});
const findings = () => ({schema_version: 'admin_dlp_findings.v1', tenant_id: 'own', no_secret_attestation: true,
  findings: [
    {id: 'e1', timestamp: '2026-12-20T00:00:00Z', action: 'block', identifier_types: ['email'], destination: 'a.example.test', rule_id: 'policy-1'},
    {id: 'e2', timestamp: '2026-12-20T00:01:00Z', action: 'observe', identifier_types: ['email'], destination: 'b.example.test', rule_id: 'policy-gone'},
  ],
  summary: {total: 2, returned: 2, blocked: 1, by_identifier: {email: 2}, by_action: {block: 1, observe: 1}, by_destination: {}}});

function screen({permissions = ['admin.dlp.read', 'admin.dlp.write'], lang = 'en'} = {}) {
  const tables = [], modals = [], opened = [];
  const el = (tag, props = {}, children = []) => {
    const n = {tag, props, children: [children].flat().filter((x) => x != null), style: {}, isConnected: true,
      appendChild(x) { this.children.push(x); }, querySelector() { return {addEventListener() {}}; }};
    Object.defineProperty(n, 'innerHTML', {set() { this.children = []; }});
    return n;
  };
  const policies = [{id: 'policy-1', tenant_id: 'own', name: 'Protect uploads', identifiers: ['email'], on_match: 'block'}];
  const ctx = vm.createContext({
    el, bl: (x) => x[lang], operateTenant: '', idpSession: {permissions},
    uiBadge: (text) => ({text}), emptyBox: (text) => ({text}), uiState() {}, freshRender: () => () => true,
    simpleTable: (headers, rows) => { tables.push(rows); return {headers, rows}; },
    window: {dsseFormatTime: (s) => s},
    uiField: (spec) => ({el: el('div'), get: () => spec.value, set() {}, focus() {}, validate: () => true, setError() {}}),
    uiModal: (spec) => { modals.push(spec); return {close() {}}; },
    uiToast() {},
    DLP_BUILTIN_IDENTIFIERS: [{id: 'email', label: {en: 'Email', ja: 'メールアドレス'}}],
    renderGroup: (id) => opened.push(id),
    apiFetch: async (method, path) => {
      if (path === '/admin/tenant') return ok({tenant_id: 'own'});
      if (path === '/admin/dlp-policies') return ok({policies});
      if (path === '/admin/dlp-classifiers') return ok({classifiers: []});
      if (path === '/admin/dlp-fingerprints') return ok({datasets: []});
      if (path.startsWith('/admin/dlp-findings')) return ok(findings());
      return {ok: false, status: 404};
    },
  });
  vm.runInContext(librarySource, ctx);
  vm.runInContext(findingsSource, ctx);
  vm.runInContext(policiesSource, ctx);
  return {ctx, tables, modals, opened, el};
}

const anchors = (n, out = []) => {
  if (!n || typeof n !== 'object') return out;
  if (n.tag === 'a') out.push(n);
  (n.children || []).forEach((c) => anchors(c, out));
  return out;
};

test('a finding\'s policy is a link to that policy, and a deleted one is words', async () => {
  const s = screen();
  await s.ctx.renderDLPFindingsView(s.el('div'));
  const [first, second] = s.tables[0];
  const links = anchors(first[2]);
  assert.equal(links.length, 1);
  assert.equal(links[0].props.text, 'policy: Protect uploads');
  assert.equal(links[0].props['data-dlp-policy'], 'policy-1');
  assert.equal(anchors(second[2]).length, 0, 'a deleted policy opens nothing');
  assert.equal(second[2].children[1].props.text, 'policy: deleted');
  let prevented = false;
  links[0].props.onClick({preventDefault() { prevented = true; }});
  assert.ok(prevented);
  assert.deepEqual(s.opened, ['dlp-policies']);
});

test('DLP Policies opened from a finding opens that policy\'s editor, once', async () => {
  const s = screen();
  s.ctx.dlpPoliciesOpen('policy-1');
  await s.ctx.renderDLPPoliciesView(s.el('div'));
  await new Promise(setImmediate);
  assert.equal(s.modals.length, 1);
  assert.equal(s.modals[0].title, 'Edit DLP policy');
  // The next visit is an ordinary one.
  await s.ctx.renderDLPPoliciesView(s.el('div'));
  await new Promise(setImmediate);
  assert.equal(s.modals.length, 1);
});

test('a reader who may not change policies gets the list, not the editor', async () => {
  const s = screen({permissions: ['admin.dlp.read']});
  s.ctx.dlpPoliciesOpen('policy-1');
  await s.ctx.renderDLPPoliciesView(s.el('div'));
  await new Promise(setImmediate);
  assert.equal(s.modals.length, 0);
  assert.equal(s.tables.length, 1, 'the list is shown');
});
