import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

const source = readFileSync(new URL('./certs.js', import.meta.url), 'utf8');
const start = source.indexOf('function tenantDeviceCAControl(host) {');
const end = source.indexOf('// prefillPEM', start);
assert.ok(start >= 0 && end > start, 'tenant device CA control must remain reviewable');

const el = (tag, props = {}, children = []) => ({
  tag, props, children: (Array.isArray(children) ? children : [children]).filter(Boolean),
  appendChild(child) { this.children.push(child); },
  addEventListener() {},
});
const texts = (node) => [node && node.props && node.props.text, ...((node && node.children) || []).flatMap(texts)]
  .filter(Boolean).join(' ');
const buttons = (node) => [...(node && node.tag === 'button' ? [node] : []), ...((node && node.children) || []).flatMap(buttons)];

// GET /admin/tenant-cas answers one row per tenant, whose `cas` lists the registered CAs.
const registrations = [
  { tenant_id: 'Acme', ca_count: 1, cas: [{ tenant_id: 'Acme', common_name: 'own-CA', sha256: 'aa'.repeat(32),
    not_after: '2027-06-01T00:00:00Z', days_left: 171, expired: false }] },
  { tenant_id: 'acme', ca_count: 1, cas: [{ tenant_id: 'acme', common_name: 'other-tenant-CA', sha256: 'bb'.repeat(32) }] },
  { tenant_id: '', ca_count: 1, cas: [{ tenant_id: '', common_name: 'unattributed-CA', sha256: 'cc'.repeat(32) }] },
];

function render({ operateTenant = 'Acme', deployment = false, permissions, language = 'en', rows = registrations } = {}) {
  const context = vm.createContext({
    el, bl: value => value[language], uiBadge: label => el('span', { text: label }), uiWhen: v => 'WHEN(' + v + ')',
    operateTenant, _pkiDeviceAuthority: null, _pkiTenantCAs: rows,
    pkiDeploymentAct: () => deployment,
    idpSession: permissions ? { permissions } : null,
  });
  vm.runInContext(source.slice(source.indexOf('function pkiSessionMay('), source.indexOf('// pkiAnsweredBy names')), context);
  vm.runInContext(source.slice(start, end), context);
  return vm.runInContext('tenantDeviceCAControl({})', context);
}

test('selected organization shows only its exact tenant CA registrations', () => {
  const rendered = texts(render());
  assert.match(rendered, /own-CA/);
  assert.doesNotMatch(rendered, /other-tenant-CA|unattributed-CA/);
});

// 2026-12-12, found writing the help: the rows are per tenant, and the card read `subject` off them, so a
// registered CA showed as "Registered" over an empty line.
test('a registered CA is named, with when it stops admitting devices', () => {
  assert.match(texts(render()), /own-CA valid until WHEN\(2027-06-01T00:00:00Z\) \(171 days left\)/);
  assert.match(texts(render({ language: 'ja' })), /own-CA WHEN\(2027-06-01T00:00:00Z\)まで有効（残り171日）/);
  const expired = [{ tenant_id: 'Acme', cas: [{ common_name: 'old-CA', expired: true, not_after: '2026-01-01T00:00:00Z' }] }];
  assert.match(texts(render({ rows: expired, language: 'ja' })), /old-CA 期限切れ/);
});

// The operator answering for the whole deployment is in no tenant: the card was about nobody, and its buttons
// would have acted on the operator's own organization.
test('the operator answering for the deployment is not shown this tenant card', () => {
  const card = render({ deployment: true });
  assert.equal(card.props.style, 'display:none');
  assert.equal(buttons(card).length, 0);
});

// Analysts and auditors read this screen and are refused every act on it.
test('a role that only reads sees the registrations and no buttons', () => {
  const reader = render({ permissions: ['admin.certs.read', 'admin.enrollment.read'] });
  assert.equal(buttons(reader).length, 0);
  assert.match(texts(reader), /own-CA/);
  const admin = render({ permissions: ['admin.enrollment.write'] });
  // Remove is beside each CA registered for the tenant (0.5.2, B6).
  assert.deepEqual(buttons(admin).map(b => b.props.text), ['Let this deployment issue them', "Register this tenant's device CA", 'Remove']);
  const top = render({ permissions: ['admin.tenant.admin'] });
  assert.equal(buttons(top).length, 3);
});
