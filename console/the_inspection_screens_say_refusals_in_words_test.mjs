import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

// Found writing the Inspection Settings help (0.5.2): a save the server refused read "The outcome is
// unconfirmed" after the server's English reason (and an unconfirmed outcome read it twice), the server's warning
// and load failures were English ("HTTP 403", "Error: Organization unavailable"), the closing note pointed at a
// list "below" with nothing below it, and the groups that hold Slack's, Google's and Microsoft 365's files were
// called "calls", which hid that leaving them uninspected leaves those files unchecked by DLP.
const source = readFileSync(new URL('./effective_policy.js', import.meta.url), 'utf8');

function load(lang, extra = {}) {
  const context = vm.createContext({ bl: (o) => (o && (o[lang] || o.en)) || '', ...extra });
  vm.runInContext(source, context);
  return context;
}

test('a refused write says why and that nothing changed; a failed one says the outcome is unknown, once', async () => {
  const shown = [];
  const result = { isConnected: true, querySelectorAll: () => [], prepend: (n) => shown.push(n) };
  const c = load('ja', { el: (tag, attrs) => ({ tag, ...attrs }) });
  await c.inspectionPostureMutation(result, async () => { throw c.postureFailure({ ok: false, status: 400, body: { error: 'use a hostname or *.suffix, without a URL, path or port' } }); });
  assert.equal(shown[0].text, '保存できませんでした。宛先は、ホスト名か *.example.com の形で、URL・パス・ポートを付けずに入力してください。');
  assert.equal(shown[0].title, 'use a hostname or *.suffix, without a URL, path or port');
  await c.inspectionPostureMutation(result, async () => { throw c.postureFailure({ ok: false, status: 403, body: { error: 'only the deployment operator, outside a customer context, may change deployment inspection defaults' } }); });
  assert.equal(shown[1].text, '変更できませんでした。配備全体の既定値を変えられるのは、どのテナントにも入っていないオペレーターだけです。');
  await c.inspectionPostureMutation(result, async () => { throw c.postureFailure({ ok: false, status: 500, body: { error: 'Storage did not confirm the inspection change.' } }); });
  assert.equal(shown[2].text, c.postureUnknown());
  await c.inspectionPostureMutation(result, async () => { throw new Error(c.postureUnknown()); });
  assert.equal(shown[3].text, c.postureUnknown(), 'said once');
  await c.inspectionPostureMutation(result, async () => { throw new Error('Invalid inspection settings or organization response'); });
  assert.equal(shown[4].text, c.postureUnknown(), 'no internal English');
  // The one latin word left is the example a reader types.
  for (const n of shown) assert.doesNotMatch(n.text.replace('*.example.com', ''), /[A-Za-z]{4,}/, n.text);
});

test('a later refusal after an earlier removal is not called "nothing changed"', () => {
  assert.match(source, /if\(!response\?\.ok\)\{const failure=postureFailure\(response\);if\(removed\)failure\.refused=false;throw failure\}removed\+\+;/);
});

test('the server\'s warning and a failed read are said in the reader\'s words', () => {
  const c = load('ja');
  const w = c.postureWarningText('bypass_default is decrypting no SaaS sign-in host — tenant restriction (header injection on login.* / accounts.*) will NOT work. Select a SaaS sign-in preset (m365_auth/google_auth/…) or add the sign-in hosts to the decrypt allowlist.');
  assert.match(w, /^サインインのサービスを1つも傍受していないため/);
  assert.doesNotMatch(w, /bypass_default|m365_auth/);
  assert.equal(c.postureReadFailure({ status: 403 }), '傍受の設定を見る権限がありません。');
  assert.equal(c.postureReadFailure(null), '傍受の設定を読み込めませんでした。');
  assert.doesNotMatch(source, /"HTTP " \+ r\.status/);
});

test('the closing note does not point at a list below it', () => {
  const c = load('ja');
  for (const mode of ['decrypt_all', 'bypass_default']) assert.doesNotMatch(c.posturePlainNote({ default_mode: mode }), /下で|下に/);
});

test('the service groups are named for what they hold and say what is lost', () => {
  const c = load('ja');
  assert.equal(c.catalogGroupLabel('slack_media'), 'Slack のファイル');
  assert.equal(c.catalogGroupLabel('google_optimize'), 'Google のファイルと動画');
  assert.equal(c.catalogGroupLabel('m365_optimize'), 'Microsoft 365 のファイルと会議');
  for (const g of ['slack_media', 'google_optimize', 'm365_optimize']) {
    assert.doesNotMatch(c.catalogGroupLabel(g), /通話/);
    assert.match(c.bl(c.bypassGroupWords(g).what), /DLP で検査されません/);
  }
});
