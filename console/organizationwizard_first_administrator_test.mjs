import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// The wizard's last step, the first administrator, on the 0.5.1 walk: invited with the older role name ("Administrator
// (legacy name)" on the new customer's list), and an address already used elsewhere produced a tenant, a toast
// without a reason, and no dialog to correct it in.
function wizard({invite, answerUndelegated = false}) {
  let dialog, closed = false;
  const calls = [], toasts = [], handovers = [], checklists = [];
  const fields = {};
  const el = (tag, props = {}, children = []) => ({
    tag, ...props, children, style: {}, textContent: props.text,
    addEventListener(event, handler) { this[event] = handler; },
  });
  const context = vm.createContext({
    el,
    document: {createTextNode: text => ({text})},
    bl: labels => labels.en,
    uiField: spec => {
      const f = {el: el('input'), value: spec.value || '', error: '',
        validate() { const msg = spec.validate ? spec.validate(this.value) : ''; this.error = msg; return !msg && (!spec.required || !!this.value); },
        get() { return this.value; }, focus() {}, setError(msg) { this.error = msg; }};
      fields[spec.name] = f; return f;
    },
    uiModal: spec => { dialog = spec; return {close() { if (closed) return; closed = true; if (spec.onClose) spec.onClose(); }}; },
    uiToast: (message, kind) => toasts.push({message, kind}),
    renderOrganizationsView: () => {},
    openOrgSetup: t => checklists.push(t),
    openInvitationHandover: (inv, opts) => handovers.push({inv, opts}),
    apiFetch: async (method, path, body, plane, signal, tenant) => {
      calls.push({method, path, body: JSON.parse(JSON.stringify(body || null)), tenant});
      if (method === 'GET') return {ok: true, body: {edges: [{region_id: 'region-a'}]}};
      if (path === '/admin/tenants') return {ok: true, body: {tenant_id: 'tenant_new', ...(body.operator_managed === true && !answerUndelegated ? {operator_managed: true} : {})}};
      if (path === '/admin/operator-delegation') return {ok: true, body: {}};
      if (path === '/admin/admins/invite') return invite(body, calls);
      return {ok: false, status: 500};
    },
  });
  vm.runInContext(readFileSync(new URL('./tenant_fleet_settings.js', import.meta.url), 'utf8'), context);
  context.saveTenantWithFleetConfirmation = async (path, body) => context.apiFetch('POST', path, body, 'control');
  vm.runInContext(readFileSync(new URL('./organizationwizard.js', import.meta.url), 'utf8'), context);
  return {context, calls, toasts, handovers, checklists, fields, open: () => context.openOrganizationWizard({}),
    get dialog() { return dialog; }, get closed() { return closed; },
    button: text => dialog.footer.find(b => b.text === text || b.textContent === text)};
}
const ok = body => ({ok: true, status: 201, body: {invitation: {to: body.email, subject: 'S', body: 'B', link: 'https://example.invalid/i', ttl_hours: 24}}});
const taken = () => ({ok: false, status: 409, body: {error: 'this email address is already an administrator in another organization'}});

test('the first administrator is invited as an Administrator, not by the legacy name, inside the new tenant', async () => {
  const w = wizard({invite: ok});
  await w.open();
  w.fields.name.value = 'New Corp'; w.fields.admin.value = 'first@example.invalid';
  await w.button('Create tenant').click();
  const invite = w.calls.find(c => c.path === '/admin/admins/invite');
  assert.deepEqual(invite.body.roles, ['tenant_admin']);
  assert.equal(invite.tenant, 'tenant_new');
  assert.equal(w.closed, true);
  assert.equal(w.handovers.length, 1);
});

test('an address already used by another tenant stops this step with the reason, and the tenant is not made twice', async () => {
  let attempt = 0;
  const w = wizard({invite: body => (++attempt === 1 ? taken() : ok(body))});
  await w.open();
  w.fields.name.value = 'New Corp'; w.fields.admin.value = 'taken@example.invalid';
  await w.button('Create tenant').click();
  assert.equal(w.closed, false, 'the dialog stays on the step that failed');
  assert.match(w.fields.admin.error, /already an administrator of another tenant/);
  assert.equal(w.toasts.filter(t => /invite from Administrators/.test(t.message)).length, 0);
  assert.equal(w.button('Finish without inviting').style.display, '');
  w.fields.admin.value = 'other@example.invalid';
  await w.button('Invite').click();
  assert.equal(w.calls.filter(c => c.path === '/admin/tenants').length, 1, 'the tenant is created once');
  assert.equal(w.calls.filter(c => c.path === '/admin/operator-delegation').length, 0, 'who runs it is chosen in the creation itself');
  assert.deepEqual(w.calls.filter(c => c.path === '/admin/admins/invite').map(c => c.body.email), ['taken@example.invalid', 'other@example.invalid']);
  assert.equal(w.closed, true);
  assert.equal(w.handovers[0].inv.to, 'other@example.invalid');
});

test('finishing without an invitation, or closing the dialog, still shows the tenant and its checklist', async () => {
  for (const how of ['finish', 'close']) {
    const w = wizard({invite: taken});
    await w.open();
    w.fields.name.value = 'New Corp'; w.fields.admin.value = 'taken@example.invalid';
    await w.button('Create tenant').click();
    if (how === 'finish') w.button('Finish without inviting').click(); else w.dialog.footer[0].onClick();
    assert.equal(w.checklists.length, 1, how);
    assert.equal(w.checklists[0].tenant_id, 'tenant_new');
    assert.equal(w.handovers.length, 0);
  }
});

test('the handover from the wizard can issue a new link for the same address in the new tenant', async () => {
  const w = wizard({invite: ok});
  await w.open();
  w.fields.name.value = 'New Corp'; w.fields.admin.value = 'first@example.invalid';
  await w.button('Create tenant').click();
  const again = await w.handovers[0].opts.onReissue();
  assert.equal(again.to, 'first@example.invalid');
  const invites = w.calls.filter(c => c.path === '/admin/admins/invite');
  assert.equal(invites.length, 2);
  assert.equal(invites[1].tenant, 'tenant_new');
  assert.deepEqual(invites[1].body.roles, ['tenant_admin']);
});

// A tenant that runs itself gets an administrator with the first invitation, and the server refuses the operator a
// second one there (0.5.2, C4): the handover offers no new link for it.
test('the handover offers no new link for a tenant that runs itself', async () => {
  for (const [run, answerUndelegated, offered] of [['themselves', false, false], ['operator', true, false], ['operator', false, true]]) {
    const w = wizard({invite: ok, answerUndelegated});
    await w.open();
    w.fields.name.value = 'New Corp'; w.fields.admin.value = 'first@example.invalid'; w.fields.run.value = run;
    await w.button('Create tenant').click();
    assert.equal(w.handovers.length, 1, run);
    assert.equal(typeof w.handovers[0].opts.onReissue === 'function', offered, run + (answerUndelegated ? ' (not set to run it)' : ''));
    assert.equal(typeof w.handovers[0].opts.onClosed, 'function', 'the checklist still follows the handover');
  }
});

test('a malformed address is refused before the tenant is created', async () => {
  const w = wizard({invite: ok});
  await w.open();
  w.fields.name.value = 'New Corp'; w.fields.admin.value = 'not-an-address';
  await w.button('Create tenant').click();
  assert.equal(w.calls.filter(c => c.method !== 'GET').length, 0);
  assert.match(w.fields.admin.error, /valid email/);
});

// The allowed regions restrict where the tenant's traffic passes (the Edges its devices are given and accept it,
// application routes, site regions); nothing keeps the tenant's logs or other data inside them, so the wizard does
// not promise it.
test('the region choice is named as on the edit form and promises no data residency', async () => {
  const w = wizard({invite: ok});
  await w.open();
  const texts = [];
  const walk = n => { if (!n || typeof n !== 'object') return; if (typeof n.text === 'string') texts.push(n.text); (n.children || []).flat(Infinity).forEach(walk); };
  w.dialog.body.forEach(walk);
  assert.ok(texts.includes('Allowed regions'), texts.join(' | '));
  assert.ok(texts.includes('This tenant\'s traffic passes only through the ticked regions. None ticked: any region.'));
  const src = readFileSync(new URL('./organizationwizard.js', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /Regions they may occupy|traffic and data stay|選んだリージョンの中にとどまります/);
  assert.match(src, /このテナントの通信は、選んだリージョンだけを通ります。1つも選ばないと、どのリージョンでも使えます。/);
});

// Who runs it is chosen in the creation itself: after it, only the tenant's administrators can let the operator run
// it (0.5.2, decision C4). The answer is read, not assumed.
test('who runs the tenant is sent with its creation, and an answer that does not say so is reported', async () => {
  for (const [choice, sent] of [['operator', true], ['themselves', false]]) {
    const w = wizard({invite: ok});
    await w.open();
    w.fields.name.value = 'New Corp'; w.fields.run.value = choice;
    await w.button('Create tenant').click();
    const created = w.calls.filter(c => c.path === '/admin/tenants');
    assert.equal(created.length, 1);
    assert.equal(created[0].body.operator_managed, sent, choice);
    assert.equal(w.calls.filter(c => c.path === '/admin/operator-delegation').length, 0);
    assert.equal(w.toasts.filter(t => t.kind === 'err').length, 0, choice);
  }
  const w = wizard({invite: ok, answerUndelegated: true});
  await w.open();
  w.fields.name.value = 'New Corp';
  await w.button('Create tenant').click();
  assert.match(w.toasts.find(t => t.kind === 'err').message, /not set to run it\. Only its administrators can now let you run it/);
});
