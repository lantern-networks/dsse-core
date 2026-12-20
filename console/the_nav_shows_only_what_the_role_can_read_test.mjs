import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

// The navigation offered Operator access, Tenant settings and Administrators to roles the server refuses on the
// read each screen opens with, so the screen opened on "no permission". It now shows them only to a session
// holding a permission the server accepts there, and keeps them when that is not known here.

const app = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
function slice(src, start) {
  const at = src.indexOf(start);
  assert.ok(at >= 0, start);
  let depth = 0, i = src.indexOf('{', at);
  for (; i < src.length; i++) { if (src[i] === '{') depth++; else if (src[i] === '}' && --depth === 0) break; }
  return src.slice(at, i + 1) + ';\n';
}
const nav = slice(app, 'const NAV_READ_PERMISSIONS = {') + slice(app, 'function navSessionMayRead(id)') + slice(app, 'function navGroupVisible(id)');

function visible(session, {operator = false, operateTenant = ''} = {}) {
  const c = vm.createContext({window: {dsseEntitlements: {dlp: true}}, DLP_NAV_IDS: [], OPERATOR_GROUPS: ['operator-home', 'tenants', 'tenant-settings'],
    signedInAsOperator: () => operator, answeringForTheDeployment: () => operator && !operateTenant});
  vm.runInContext('var idpSession = ' + JSON.stringify(session) + '; var operateTenant = ' + JSON.stringify(operateTenant) + ';\n' + nav, c);
  return id => c.navGroupVisible(id);
}

// The read permissions, from the roles the server defines (admin_auth_store.go).
const roles = {
  analyst: ['admin.state.read', 'admin.logs.read', 'admin.policy.read', 'admin.tenant.read', 'admin.endpoints.read'],
  auditor: ['admin.state.read', 'admin.logs.read', 'admin.accounts.read', 'admin.api_tokens.read', 'admin.tenant.read'],
  approver: ['admin.state.read', 'admin.approval.read', 'admin.approval.write'],
  admin: ['admin.accounts.read', 'admin.accounts.write', 'admin.config.read', 'admin.config.write', 'admin.tenant.read', 'admin.tenant.write'],
};

test('each of the three screens is shown only to a role the server lets read it', () => {
  const show = (role) => { const v = visible({auth_method: 'admin_session', permissions: roles[role]}); return ['operator-access', 'tenant-settings', 'administrators'].filter(v); };
  assert.deepEqual(show('admin'), ['operator-access', 'tenant-settings', 'administrators']);
  assert.deepEqual(show('analyst'), ['tenant-settings']);
  assert.deepEqual(show('auditor'), ['tenant-settings', 'administrators']);
  assert.deepEqual(show('approver'), []);
  const v = visible({auth_method: 'admin_session', permissions: roles.approver});
  assert.equal(v('grants'), true, 'other screens are not touched');
});

test('the screens stay when the permissions are not known here, or the operator is inside a tenant', () => {
  for (const id of ['operator-access', 'tenant-settings', 'administrators']) {
    assert.equal(visible(null)(id), true, 'API-token sign-in: no session permissions');
    assert.equal(visible({auth_method: 'admin_session'})(id), true, 'a session without a permission list');
    assert.equal(visible({auth_method: 'admin_session', permissions: ['*']})(id), true, 'owner');
    assert.equal(visible({auth_method: 'admin_session', permissions: []}, {operator: true, operateTenant: 'tenant_x'})(id), true,
      'an operator inside a tenant: the delegation decides on the server');
  }
});

test('the operator\'s own Tenant settings follows the same rule outside a tenant', () => {
  assert.equal(visible({permissions: roles.admin}, {operator: true})('tenant-settings'), true);
  assert.equal(visible({permissions: ['admin.tenant.admin']}, {operator: true})('tenant-settings'), false);
  assert.equal(visible({permissions: ['admin.tenant.admin']}, {operator: true})('tenants'), true);
});

test('the nav descriptions say what the screens do, in the glossary\'s words', () => {
  assert.match(app, /and the 50 most recent times they used it\./);
  assert.doesNotMatch(app, /and every time they used it/);
  assert.match(app, /一時的なアクセスの承認の一覧です。ここから失効させられます。/);
  assert.doesNotMatch(app, /ここから取り消せます/);
});

test('a sensitive group in the rule editor is badged in the reader\'s language, as Groups and services names it', () => {
  const make = (tag, attrs = {}, children = []) => {
    const node = {tag, text: attrs.text || '', children: [], style: {}, classList: {add() {}, toggle() {}}, appendChild(c) { this.children.push(c); return c; }, addEventListener() {}};
    for (const ch of [children].flat()) if (ch) node.appendChild(ch);
    return node;
  };
  for (const [lang, want] of [['ja', '機密'], ['en', 'Sensitive']]) {
    const c = vm.createContext({bl: b => b[lang], el: make, uiBadge: label => make('span', {text: label})});
    vm.runInContext(readFileSync(new URL('./rules.js', import.meta.url), 'utf8'), c);
    const picker = c.subjectPicker('Destination', [{id: 'g1', label: 'Domain controllers', kind: 'group', tier0: true}]);
    const text = JSON.stringify(picker.el);
    assert.match(text, new RegExp('"' + want + '"'));
    assert.doesNotMatch(text, /Tier-0/);
  }
  assert.match(readFileSync(new URL('./assets.js', import.meta.url), 'utf8'), /ja: "機密" \}/, 'the same word as Groups and services');
});
