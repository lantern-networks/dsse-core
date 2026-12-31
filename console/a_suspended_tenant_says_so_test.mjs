import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

// 2026-12-31, walked on a lab: after an organization was suspended, every list of its signed-in administrator said
// "you do not have permission to see this list", and nothing said why. The server names the reason by code; the
// Console says it once across the top, and takes it away when the organization answers again.
const app = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
const between = (from, to) => app.slice(app.indexOf(from), app.indexOf(to));

function open(answers) {
  const bar = {style: {display: 'none'}, children: [], classList: {remove() {}},
    appendChild(child) { this.children.push(child); }};
  Object.defineProperty(bar, 'textContent', {set(v) { if (v === '') this.children.length = 0; }, get() { return ''; }});
  const seen = {refreshed: 0, timers: 0, cleared: 0};
  const context = vm.createContext({
    localStorage: {getItem: () => ''},
    document: {getElementById: (id) => (id === 'mode-banner' ? bar : null), createElement: (tag) => ({tag, className: '', textContent: ''})},
    setInterval: () => { seen.timers++; return 7; },
    clearInterval: () => { seen.cleared++; },
    fetch: async () => answers.shift(),
  });
  vm.runInContext(between('const CP_AUTHORED_WRITES = [', '// offerOperatorElevation asks') +
    between('// sayAcrossTheTop puts one sentence', '// ★ AN OPERATOR OUTSIDE AN ORGANIZATION HAS NO CONNECTOR-ACCESS POSTURE').split('async function refreshModeBanner')[0] +
    '\nlet lang = "ja", modeBannerTimer = 3, sessionRevalidationNotified = false; const bl = (m) => m[lang];' +
    '\nfunction refreshModeBanner() { globalThis.__seen.refreshed++; }', context);
  context.__seen = seen;
  return {context, bar, seen};
}
const answer = (status, body) => ({status, ok: status < 300, text: async () => JSON.stringify(body), json: async () => body});

test('an administrator of a suspended tenant is told so, once, across the top', async () => {
  const {context, bar, seen} = open([
    answer(403, {error: 'this organization is suspended', code: 'tenant_suspended'}),
    answer(403, {error: 'this organization is suspended', code: 'tenant_suspended'}),
  ]);
  const first = await context.apiFetch('GET', '/admin/enrolled-devices');
  assert.equal(first.status, 403); // the caller is answered as before
  assert.equal(bar.style.display, '');
  assert.equal(bar.children.length, 1, 'no reload is offered: it leads to a sign-in that is refused for the same reason');
  assert.match(bar.children[0].textContent, /このテナントは停止されているため、表示も変更もできません。端末の保護は続いています。オペレーターに連絡してください。/);
  assert.doesNotMatch(bar.children[0].textContent, /[A-Za-z]/);
  assert.equal(seen.cleared, 0, 'the banner keeps taking its turns: that is how the sentence goes away by itself');
  await context.apiFetch('GET', '/admin/rules');
  assert.equal(bar.children.length, 1, 'one sentence, however many requests are refused');
});

// Found in review: the sentence was written once and then left, so it stayed in the language the page was in when
// the suspension was learned. It is written again at each such answer, in the language of the page then.
test('the sentence follows a change of language', async () => {
  const {context, bar} = open([
    answer(403, {error: 'this organization is suspended', code: 'tenant_suspended'}),
    answer(403, {error: 'this organization is suspended', code: 'tenant_suspended'}),
  ]);
  vm.runInContext('lang = "en"', context);
  await context.apiFetch('GET', '/admin/rules');
  assert.match(bar.children[0].textContent, /^● This organization is suspended/);
  vm.runInContext('lang = "ja"', context); // the administrator presses 日本語; the banner's turn asks again
  await context.apiFetch('GET', '/admin/east-west');
  assert.equal(bar.children.length, 1);
  assert.match(bar.children[0].textContent, /^● このテナントは停止されているため/);
});

test('another refusal is not mistaken for a suspension', async () => {
  const {context, bar} = open([answer(403, {error: 'missing permission admin.devices.read'})]);
  await context.apiFetch('GET', '/admin/enrolled-devices');
  assert.equal(bar.children.length, 0);
  assert.equal(bar.style.display, 'none');
});

test('when the tenant answers again, the sentence goes and the banner comes back', async () => {
  const {context, seen} = open([
    answer(403, {error: 'this organization is suspended', code: 'tenant_suspended'}),
    answer(200, {devices: []}),
    answer(200, {devices: []}),
  ]);
  await context.apiFetch('GET', '/admin/enrolled-devices');
  await context.apiFetch('GET', '/admin/enrolled-devices');
  assert.equal(seen.refreshed, 1);
  await context.apiFetch('GET', '/admin/enrolled-devices');
  assert.equal(seen.refreshed, 1, 'withdrawn once');
});

// Found in review: the banner's own turn can be the first request to learn of the suspension. It said so through
// apiFetch and then, having no enforcement mode to show, hid the banner it had just written. Said once, the
// sentence never came back.
test('the banner\'s own turn does not hide what it has just learned', async () => {
  const bar = {style: {display: ''}, children: [], classList: {remove() {}, toggle() {}},
    appendChild(child) { this.children.push(child); }};
  Object.defineProperty(bar, 'textContent', {set(v) { if (v === '') this.children.length = 0; }, get() { return ''; }});
  const context = vm.createContext({
    localStorage: {getItem: () => ''},
    document: {getElementById: (id) => (id === 'mode-banner' ? bar : null), createElement: (tag) => ({tag, className: '', textContent: ''})},
    setInterval: () => 7, clearInterval() {},
    fetch: async () => answer(403, {error: 'this organization is suspended', code: 'tenant_suspended'}), // the session question too
  });
  const refresh = app.slice(app.indexOf('async function refreshModeBanner()'));
  vm.runInContext(between('const CP_AUTHORED_WRITES = [', '// offerOperatorElevation asks') +
    between('async function revalidateSession()', 'async function refreshModeBanner()') +
    refresh.slice(0, refresh.indexOf('\n}\n') + 3) +
    '\nlet lang = "ja", modeBannerTimer = 3; const bl = (m) => m[lang];' +
    '\nidpSession = {auth_method: "admin_session", principal_id: "adm_1", tenant_id: "tenant_1"};' +
    '\nfunction signedInAsOperator() { return false; } function setEastWestMode() {}', context);
  await context.refreshModeBanner();
  assert.equal(bar.style.display, '', 'the sentence was hidden by the turn that learned it');
  assert.equal(bar.children.length, 1);
  assert.match(bar.children[0].textContent, /このテナントは停止されているため/);
  await context.refreshModeBanner(); // a later turn (language switch, the tab becoming visible) leaves it too
  assert.equal(bar.style.display, '');
  assert.match(bar.children[0].textContent, /このテナントは停止されているため/);
});

// Found in review: with the banner's timer stopped and its turns returning early, a page nobody touched went on
// saying "suspended" after the organization was made active again. The turns go on asking; the sentence stays
// while the answer is the same, and goes with the first answer that is not.
test('on a page nobody touches, the sentence goes when the tenant is active again', async () => {
  const bar = {style: {display: ''}, children: [], classList: {remove() {}, toggle() {}},
    appendChild(child) { this.children.push(child); }};
  Object.defineProperty(bar, 'textContent', {set(v) { if (v === '') this.children.length = 0; }, get() { return ''; }});
  let suspended = true, asked = 0, mayReadTheMode = true;
  const context = vm.createContext({
    localStorage: {getItem: () => ''},
    document: {getElementById: (id) => (id === 'mode-banner' ? bar : null), createElement: (tag) => ({tag, className: '', textContent: ''})},
    setInterval: () => 7, clearInterval() { throw new Error('the timer was stopped'); },
    fetch: async (url) => {
      if (suspended) { if (url !== '/admin/session') asked++; return answer(403, {error: 'this organization is suspended', code: 'tenant_suspended'}); }
      if (url === '/admin/session') return answer(200, {auth_method: 'admin_session', principal_id: 'adm_1', tenant_id: 'tenant_1'});
      asked++;
      return mayReadTheMode ? answer(200, {mode: 'observe'}) : answer(403, {error: 'missing permission admin.eastwest.read'});
    },
  });
  const refresh = app.slice(app.indexOf('async function refreshModeBanner()'));
  vm.runInContext(between('const CP_AUTHORED_WRITES = [', '// offerOperatorElevation asks') +
    between('async function revalidateSession()', 'async function refreshModeBanner()') +
    refresh.slice(0, refresh.indexOf('\n}\n') + 3) +
    '\nlet lang = "ja", modeBannerTimer = 3; const bl = (m) => m[lang];' +
    '\nidpSession = {auth_method: "admin_session", principal_id: "adm_1", tenant_id: "tenant_1"};' +
    '\nfunction signedInAsOperator() { return false; } function setEastWestMode() {}', context);
  await context.refreshModeBanner(); // the turn that learns of it
  await context.refreshModeBanner(); // the next turn, still suspended
  assert.equal(asked, 2, 'a turn stopped asking, so nothing would ever take the sentence away');
  assert.equal(bar.children.length, 1);
  assert.match(bar.children[0].textContent, /このテナントは停止されているため/);
  assert.doesNotMatch(bar.children[0].textContent, /サインアウト/, 'a suspension was read as a sign-out in another tab');
  suspended = false;
  await context.refreshModeBanner(); // the turn after the operator made it active
  await new Promise((resolve) => setTimeout(resolve, 20)); // the refresh the withdrawal starts
  assert.ok(bar.children.length > 0);
  assert.doesNotMatch(bar.children[0].textContent, /停止されている/, 'the sentence is still across the top');
  assert.match(bar.children[0].textContent, /コネクター経由のアクセス：観測/);

  // An auditor may not read the enforcement mode: the banner's turn is refused for want of the permission, which
  // the server only says once the organization is no longer suspended. That answer takes the sentence away too.
  suspended = true;
  await context.refreshModeBanner();
  assert.match(bar.children[0].textContent, /このテナントは停止されているため/);
  suspended = false; mayReadTheMode = false;
  await context.refreshModeBanner();
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(bar.style.display, 'none', 'an auditor\'s page went on saying the tenant is suspended');
});
