import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('./administrators.js', import.meta.url), 'utf8');

function handover(writeText) {
  const messages = [];
  let modal;
  const context = vm.createContext({
    navigator: {clipboard: {writeText}}, bl: value => value.en,
    el: (tag, attrs = {}, children) => ({tag, ...attrs, children}),
    uiToast: (...args) => messages.push(args),
    uiModal: options => { modal = options; return {close() {}}; },
  });
  vm.runInContext(source, context);
  vm.runInContext(`openInvitationHandover({subject:'Synthetic invitation',
    body:'Give this synthetic message to the test recipient.',
    link:'https://example.invalid/synthetic-invitation'})`, context);
  return {messages, buttons: modal.footer};
}

for (const [button, expected] of [
  ['Copy message', 'Subject: Synthetic invitation\n\nGive this synthetic message to the test recipient.'],
  ['Copy link only', 'https://example.invalid/synthetic-invitation'],
]) {
  test(`${button} reports success only after the clipboard write succeeds`, async () => {
    let finish;
    const written = [];
    const fixture = handover(text => {
      written.push(text);
      return new Promise(resolve => { finish = resolve; });
    });
    const pending = fixture.buttons.find(b => b.text === button).onClick();
    assert.deepEqual(written, [expected]);
    assert.deepEqual(fixture.messages, []);
    finish();
    await pending;
    assert.deepEqual(fixture.messages, [['Copied.', 'ok']]);
  });

  test(`${button} handles clipboard rejection without claiming success`, async () => {
    const rejection = Promise.reject(new Error('synthetic permission denial'));
    rejection.catch(() => {}); // Keep old-code reproduction focused on its incorrect feedback.
    const fixture = handover(() => rejection);
    await fixture.buttons.find(b => b.text === button).onClick();
    assert.equal(fixture.messages.length, 1);
    assert.equal(fixture.messages[0][1], 'err');
    assert.match(fixture.messages[0][0], /copy.*message/i);
  });
}

// ★ ONE CLOCK ON THE PANEL (0.5.1 walk): the message already says when the link stops working; the line under it
// repeated the time in another zone. It now gives the length, and offers a reissue only where the button is.
function handoverPanel(invitation, opts) {
  let modal;
  const context = vm.createContext({
    navigator: {clipboard: {writeText: async () => {}}}, bl: value => value.ja,
    el: (tag, attrs = {}, children) => ({tag, ...attrs, children}),
    uiToast: () => {}, uiModal: options => { modal = options; return {close() {}}; },
    window: {dsseFormatTime: v => '2026/11/09 12:12:51 JST <' + v + '>'},
  });
  vm.runInContext(source, context);
  context.openInvitationHandover(invitation, opts);
  return modal;
}
test('the invitation panel states one time only: the message\'s own', () => {
  const modal = handoverPanel({subject:'S', body:'B', link:'https://example.invalid/i', expires_at:'2026-11-09T03:12:51Z', ttl_hours: 24});
  const hint = modal.body.at(-1).text;
  assert.match(hint, /有効期限は24時間で、使えるのは1回だけです/);
  assert.doesNotMatch(hint, /JST|UTC|T03:12:51Z|2026/);
  assert.doesNotMatch(hint, /発行/, 'no reissue is offered where there is no button for it');
});
test('the invitation panel offers a new link where it can issue one', () => {
  const modal = handoverPanel({subject:'S', body:'B', link:'https://example.invalid/i', ttl_hours: 24}, {onReissue: async () => null});
  assert.match(modal.body.at(-1).text, /リンクを再発行してください/);
  assert.ok(modal.footer.some(b => b.text === 'リンクを再発行'));
});

// ★ A LOST LINK IS REPLACED FROM THE ROW (0.5.1 walk): only an administrator who has not signed in yet gets the button,
// and the new link is for the same address with the roles they were invited with.
test('an invited administrator who has not signed in can be sent a new link, with the roles they were invited with', async () => {
  const calls = [];
  let modal;
  const node = (tag, attrs = {}, children = []) => ({tag, ...attrs, children: [].concat(children || []), appendChild(c) { this.children.push(c); }});
  const context = vm.createContext({
    bl: value => value.en, el: node, uiBadge: text => node('badge', {text}), uiToast: () => {},
    uiState: () => {}, freshRender: () => () => true, document: {createTextNode: text => ({text})},
    navigator: {clipboard: {writeText: async () => {}}},
    uiModal: options => { modal = options; return {close() {}}; },
    window: {dsseFormatTime: v => v}, localStorage: {getItem: () => ''},
    apiFetch: async (method, path, body) => {
      calls.push({method, path, body});
      if (method === 'GET') return {ok: true, body: {admins: [
        {principal_id: 'adm_1', email: 'new@example.invalid', roles: ['tenant_admin', 'auditor'], status: 'pending_activation'},
        {principal_id: 'adm_2', email: 'old@example.invalid', roles: ['tenant_admin'], status: 'active'},
      ]}};
      return {ok: true, status: 201, body: {invitation: {to: body.email, subject: 'S', body: 'B', link: 'https://example.invalid/i', ttl_hours: 24}}};
    },
  });
  vm.runInContext(source, context);
  const host = node('div');
  host.isConnected = true;
  Object.defineProperty(host, 'innerHTML', {set() { host.children = []; }});
  await context.renderAdminList(host);
  const rows = host.children[0].children[1].children;
  const buttons = row => row.children.at(-1).children.filter(x => x && x.tag === 'button').map(x => x.text);
  assert.ok(buttons(rows[0]).includes('New link'));
  assert.equal(buttons(rows[1]).includes('New link'), false, 'an active administrator is not re-invited');
  await rows[0].children.at(-1).children.find(x => x && x.text === 'New link').onClick();
  const invite = calls.find(c => c.method === 'POST');
  assert.equal(invite.path, '/admin/admins/invite');
  assert.deepEqual(JSON.parse(JSON.stringify(invite.body)), {email: 'new@example.invalid', roles: ['tenant_admin', 'auditor']});
  assert.ok(modal && modal.footer.some(b => b.text === 'Issue a new link'));
});
