// The Analyst and Auditor roles can read DLP Policies and Sensitive Data but hold no admin.dlp.write, so every
// change they tried was refused with the server's English ("admin permission admin.dlp.write is required"). They
// are no longer offered one. An administrator keeps the controls, and so does an operator inside a tenant: the
// tenant's delegation supplies its administrator's permissions there, and the server decides.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const library = readFileSync(new URL('./dlplibrary.js', import.meta.url), 'utf8');
const screens = {
  policies: { file: 'dlppolicies.js', render: 'renderDLPPoliciesView', key: 'policies', path: '/admin/dlp-policies',
    rows: [{ id: 'dlpp_1', name: 'Protect uploads', identifiers: ['email'], on_match: 'observe' }], buttons: ['+ Add policy', 'Edit', 'Delete'] },
  classifiers: { file: 'dlpclassifiers.js', render: 'renderDLPClassifiersView', key: 'classifiers', path: '/admin/dlp-classifiers',
    rows: [{ name: 'project_code', kind: 'keyword', keywords: ['BLUEFIN'] }], buttons: ['+ Add identifier', 'Edit', 'Delete'] },
  datasets: { file: 'dlpfingerprints.js', render: 'renderDLPFingerprintsView', key: 'datasets', path: '/admin/dlp-fingerprints',
    rows: [{ name: 'customer_record', count: 3 }], buttons: ['+ Add dataset', 'Replace…', 'Delete'] },
  values: { file: 'dlpallowlist.js', render: 'renderDLPAllowlistView', key: 'values', path: '/admin/dlp-allowlist',
    rows: ['4111 1111 1111 1111'], buttons: ['+ Add value', 'Remove'] },
};

async function render(screen, session, operateTenant = '') {
  const buttons = [], tables = [];
  const el = (tag, props = {}, children = []) => {
    const node = { tag, ...props, children: [].concat(children), style: {}, isConnected: true, querySelectorAll: () => [], appendChild(c) { this.children.push(c); } };
    if (tag === 'button') buttons.push(node.text);
    return node;
  };
  const context = vm.createContext({
    el, bl: (x) => x.en, idpSession: session, operateTenant, uiState() {}, emptyBox: () => el('div'), uiBadge: () => el('span'),
    simpleTable: (headers, rows) => { tables.push({ headers, rows }); return el('table'); },
    freshRender: (host) => { const n = host.sequence = (host.sequence || 0) + 1; return () => host.sequence === n; },
    apiFetch: async (_method, path) => {
      if (path === '/admin/tenant') return { ok: true, status: 200, body: { tenant_id: 'tenant' } };
      if (path === screen.path) return { ok: true, status: 200, body: { tenant_id: 'tenant', [screen.key]: screen.rows } };
      throw new Error('unexpected request ' + path);
    },
  });
  vm.runInContext(library, context);
  vm.runInContext(readFileSync(new URL('./' + screen.file, import.meta.url), 'utf8'), context);
  await context[screen.render](el('div'));
  await new Promise((r) => setImmediate(r));
  return { buttons, tables };
}

const analyst = { permissions: ['admin.dlp.read', 'admin.tenant.read', 'admin.policy.read'] };
const auditor = { permissions: ['admin.dlp.read', 'admin.tenant.read', 'admin.logs.read'] };
const administrator = { permissions: ['admin.dlp.read', 'admin.dlp.write', 'admin.tenant.read'] };
const operator = { permissions: ['admin.tenant.admin', 'admin.tenant.read'], is_operator_tenant: true };

for (const [name, screen] of Object.entries(screens)) {
  test(`${name}: the Analyst and Auditor read the list without controls they would be refused`, async () => {
    for (const session of [analyst, auditor, null]) {
      const view = await render(screen, session);
      assert.deepEqual(view.buttons, []);
      assert.equal(view.tables.length, 1);
      assert.equal(view.tables[0].headers.includes(''), false);
      assert.equal(view.tables[0].rows[0].length, view.tables[0].headers.length);
    }
  });
  test(`${name}: an administrator, and an operator inside a tenant, keep the controls`, async () => {
    assert.deepEqual((await render(screen, administrator)).buttons, screen.buttons);
    assert.deepEqual((await render(screen, { permissions: ['*'] })).buttons, screen.buttons);
    assert.deepEqual((await render(screen, operator, 'tenant')).buttons, screen.buttons);
    assert.deepEqual((await render(screen, operator, '')).buttons, []);
  });
}
