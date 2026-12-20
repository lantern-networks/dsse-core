import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// Found 2026-12-12 writing the help pages. On Certificates, answering for the whole deployment, a device-trust CA that
// belongs to no tenant offered "Place with an organization". It opened the tenant's own form, which names a tenant
// only when one has been entered; none had, so the server answered for the operator's own organization, which holds
// no devices, and the operator was never asked which tenant the CA belongs to.
const source = readFileSync(new URL('./certs.js', import.meta.url), 'utf8');
const go = (name) => readFileSync(new URL('../cmd/dsse-edge/' + name, import.meta.url), 'utf8');

function node(tag, props = {}, children = []) {
  const n = {tag, ...props, style: {}, disabled: false, children: [], listeners: {},
    textContent: props.text || '',
    appendChild(child) { if (child) this.children.push(child); return child; },
    addEventListener(event, fn) { this.listeners[event] = fn; }};
  for (const [k, v] of Object.entries(props)) if (k.startsWith('on') && typeof v === 'function') n.listeners[k.slice(2).toLowerCase()] = v;
  for (const child of [children].flat(Infinity)) if (child) n.children.push(child);
  Object.defineProperty(n, 'innerHTML', {set() { this.children = []; }});
  return n;
}
const buttons = (n) => [...(n && n.tag === 'button' ? [n] : []), ...((n && n.children) || []).flatMap(buttons)];
const labels = (n) => buttons(n).map(b => b.text || b.textContent);

const PEM = '-----BEGIN CERTIFICATE-----\nSTRAY\n-----END CERTIFICATE-----\n';
const stray = {id: 'device_client_ca:ee', role: 'device_client_ca', subject: 'CN=Stray CA', sha256: 'ee'.repeat(32),
  active: false, owner_unknown: true, capabilities: ['download', 'retire', 'place'], pem: PEM};
const operatorOwn = {tenant_id: 'tenant_operator', display_name: 'Operator', is_operator: true};
const acme = {tenant_id: 'tenant_acme', display_name: 'Acme'};
const beta = {tenant_id: 'tenant_beta', display_name: 'Beta'};

function load({language = 'ja', deployment = true, operateTenant = '', tenants = {ok: true, status: 200, body: {tenants: [operatorOwn, acme, beta]}},
  register = {ok: true, status: 201, body: {durable: true}}} = {}) {
  const calls = [], toasts = [], modals = [], fields = [];
  const c = vm.createContext({
    el: node, bl: v => v[language], operateTenant,
    answeringForTheDeployment: () => deployment,
    idpSession: null,
    uiBadge: text => node('span', {text}), uiCertName: s => String(s), uiFingerprint: s => node('span', {text: s}),
    uiWhen: v => String(v), uiListen: v => String(v), shortSubject: s => String(s),
    uiField: opts => {
      const f = {opts, value: opts.value || '', el: node(opts.type === 'select' ? 'select' : 'div'),
        get: () => f.value, setError(message) { f.error = message; }};
      f.area = {value: opts.value || ''};
      f.el.querySelector = (selector) => (selector === 'textarea' ? f.area : null);
      fields.push(f);
      return f;
    },
    uiToast: (message, kind) => toasts.push({message, kind}),
    uiModal: opts => { const m = {...opts, closed: false, close() { this.closed = true; }}; modals.push(m); return m; },
    uiState: (host, kind, message) => { host.children = [node('div', {text: message})]; },
    freshRender: () => () => true,
    apiFetch: async (...args) => {
      calls.push(args);
      const [method, path] = args;
      if (path === '/admin/pki/certificates') return {ok: true, status: 200, body: {items: [stray], measured_on: 'region-a/cp-1 (control plane)'}};
      if (path === '/admin/tenants') return tenants;
      if (method === 'POST' && path === '/admin/tenant-cas') return register;
      return {ok: true, status: 200, body: {has_authority: false, tenant_cas: [], paths: [], refusals: [], anchors: []}};
    },
    window: {dsseFormatTime: v => String(v)},
  });
  vm.runInContext(source, c);
  return {c, calls, toasts, modals, fields};
}

async function mapOf(f) {
  const host = node('div');
  await f.c.loadCertMap(host);
  // The redraw after a save is not what these tests look at.
  f.c.loadCertMap = () => {};
  return host;
}

test('from the deployment view the CA is placed with the tenant the operator chooses, never the operator\'s own', async () => {
  const f = load();
  const host = await mapOf(f);
  const place = buttons(host).find(b => b.text === 'テナントに割り当てる');
  assert.ok(place, labels(host).join(' / '));
  place.listeners.click();
  const m = f.modals.at(-1);
  assert.equal(m.title, 'この CA をテナントに割り当てる');
  assert.match(m.body[0].text, /選んだテナントの端末として受け入れます/);
  assert.doesNotMatch(m.body[0].text, /このテナントの端末として/);
  const tenant = f.fields.find(x => x.opts.type === 'select');
  assert.ok(tenant, 'the form does not ask which tenant');
  assert.equal(tenant.opts.label, 'テナント');
  assert.deepEqual(JSON.parse(JSON.stringify(tenant.opts.options.map(o => [o.value, o.label]))), [['', 'テナントを選んでください'], ['tenant_acme', 'Acme'], ['tenant_beta', 'Beta']]);
  assert.equal(tenant.opts.value, '', 'a tenant is chosen for the operator before they choose one');
  assert.equal(f.fields.find(x => x.opts.name === 'ca_pem').area.value, PEM, 'the certificate on the card is carried over');

  // Pressed before a tenant is chosen: refused on the form, nothing sent.
  const submit = m.footer.at(-1);
  assert.equal(submit.text, '割り当てる');
  tenant.value = '';
  await submit.listeners.click();
  assert.equal(tenant.error, '割り当てるテナントを選んでください。');
  assert.equal(f.calls.some(([method, path]) => method === 'POST' && path === '/admin/tenant-cas'), false, 'sent with no tenant chosen');

  tenant.value = 'tenant_beta';
  await submit.listeners.click();
  const post = f.calls.find(([method, path]) => method === 'POST' && path === '/admin/tenant-cas');
  assert.ok(post, 'nothing was sent');
  assert.deepEqual(JSON.parse(JSON.stringify(post[2])), {ca_pem: PEM.trim(), tenant_id: 'tenant_beta'});
  assert.equal(post[5], 'tenant_beta', 'the request does not act in the chosen tenant, so the server refuses it');
  assert.equal(m.closed, true);
  assert.deepEqual(f.toasts.at(-1), {message: '「Beta」に割り当てました。各リージョンには、次の更新で反映されます。', kind: 'ok'});
});

test('the English form says the same: the chosen tenant, by name', async () => {
  const f = load({language: 'en'});
  const host = await mapOf(f);
  buttons(host).find(b => b.text === 'Place with an organization').listeners.click();
  const m = f.modals.at(-1);
  assert.equal(m.title, 'Place this CA with a tenant');
  assert.match(m.body[0].text, /admitted as the chosen tenant's/);
  f.fields.find(x => x.opts.type === 'select').value = 'tenant_acme';
  await m.footer.at(-1).listeners.click();
  assert.match(f.toasts.at(-1).message, /^Placed with Acme\./);
});

test('with no customer tenant, or none this session may list, nothing is offered', async () => {
  for (const tenants of [
    {ok: true, status: 200, body: {tenants: [operatorOwn]}},
    {ok: true, status: 200, body: {tenants: []}},
    {ok: false, status: 403, body: {error: 'admin permission admin.tenant.admin is required'}},
    {ok: false, status: 503, body: {}},
  ]) {
    const f = load({tenants});
    const host = await mapOf(f);
    assert.equal(labels(host).includes('テナントに割り当てる'), false, JSON.stringify(tenants));
    assert.ok(labels(host).includes('信頼から外す'), 'the rest of the card is still there');
  }
});

test('a tenant that has not handed its management to the operator is said in words, on the tenant chosen', async () => {
  // The words the server refuses with (operator_delegated_access.go).
  assert.match(go('operator_delegated_access.go'), /%q has not delegated its management to the operator/);
  const f = load({register: {ok: false, status: 403,
    body: {error: '"tenant_acme" has not delegated its management to the operator, so admin permission admin.enrollment.write|admin.tenant.admin is not yours inside it.'}}});
  const host = await mapOf(f);
  buttons(host).find(b => b.text === 'テナントに割り当てる').listeners.click();
  const m = f.modals.at(-1);
  f.fields.find(x => x.opts.type === 'select').value = 'tenant_acme';
  await m.footer.at(-1).listeners.click();
  const want = 'このテナントから運用を任されていないため、この CA を割り当てられません。';
  assert.equal(f.fields.find(x => x.opts.type === 'select').error, want);
  assert.deepEqual(f.toasts.at(-1), {message: want, kind: 'err'});
  assert.equal(m.closed, false);
  assert.equal(m.footer.at(-1).disabled, false, 'another tenant can be chosen and tried');
});

test('inside a tenant, and on a customer\'s own screen, the form is the tenant\'s own and unchanged', async () => {
  for (const operateTenant of ['tenant_acme', '']) {
    const f = load({deployment: false, operateTenant});
    const host = await mapOf(f);
    assert.equal(f.calls.some(([, path]) => path === '/admin/tenants'), false, 'the tenants are not read inside a tenant');
    assert.equal(labels(host).includes('テナントに割り当てる'), false);
    const add = buttons(host).find(b => b.text === '持っている CA を登録');
    assert.ok(add, labels(host).join(' / '));
    add.listeners.click();
    const m = f.modals.at(-1);
    assert.equal(m.title, 'このテナントの端末の CA を登録');
    assert.equal(f.fields.some(x => x.opts.type === 'select'), false);
    f.fields.find(x => x.opts.name === 'ca_pem').area.value = PEM;
    assert.equal(m.footer.at(-1).text, '登録');
    await m.footer.at(-1).listeners.click();
    const post = f.calls.find(([method, path]) => method === 'POST' && path === '/admin/tenant-cas');
    assert.equal(post.length, 3, 'no tenant is named for the one request');
    assert.deepEqual(JSON.parse(JSON.stringify(post[2])), operateTenant ? {ca_pem: PEM.trim(), tenant_id: operateTenant} : {ca_pem: PEM.trim()});
    assert.deepEqual(f.toasts.at(-1), {message: '登録を保存しました。各リージョンには、次の更新で反映されます。', kind: 'ok'});
  }
});

// The server's side of it: a body naming a tenant other than the one the request acts in is refused for an operator,
// which is why the form names the chosen tenant for the request as well as in the body.
test('the route refuses an operator\'s body naming a tenant the request is not acting in', () => {
  const write = go('admin_write_tenant.go');
  assert.match(write, /adminOperatorWriteTargetAllowed\(r, target, "writing into"\)/);
  const routes = go('admin_tenant_ca_routes.go');
  assert.match(routes, /adminTenantForWrite\(r, strings\.TrimSpace\(req\.TenantID\)\)/);
});

test('a device CA the server will not keep is refused in words, by its code', async () => {
  // The codes the server refuses with (tenantca/ca_rule.go).
  const rule = readFileSync(new URL('../tenantca/ca_rule.go', import.meta.url), 'utf8');
  const cases = {
    device_ca_not_a_ca: 'これは CA の証明書ではありません。端末の証明書を発行している CA の証明書を選んでください。',
    device_ca_expired: 'この CA の証明書は有効期限が切れています。いま有効な CA の証明書を選んでください。',
    device_ca_not_yet_valid: 'この CA の証明書は、まだ有効になっていません。有効期間が始まってから、もう一度試してください。',
    device_ca_no_certificate: '証明書が見つかりませんでした。CA の証明書を PEM 形式で貼り付けてください。',
    device_ca_unreadable: 'この証明書を読み取れませんでした。CA の証明書を、そのまま貼り付けてください。',
    device_ca_in_use_elsewhere: 'この CA は、別のテナントが端末の CA としてすでに使っているため、登録できません。',
  };
  for (const [code, want] of Object.entries(cases)) {
    assert.match(rule, new RegExp('"' + code + '"'), code + ' is not a code the server sends');
    const f = load({register: {ok: false, status: 400, body: {error: 'refused', code, field: 'ca_pem'}}});
    const host = await mapOf(f);
    buttons(host).find(b => b.text === 'テナントに割り当てる').listeners.click();
    const m = f.modals.at(-1);
    f.fields.find(x => x.opts.type === 'select').value = 'tenant_acme';
    await m.footer.at(-1).listeners.click();
    assert.equal(f.fields.find(x => x.opts.name === 'ca_pem').error, want, code);
  }
});
