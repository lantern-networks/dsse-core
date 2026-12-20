// A DLP change the server refused (a 4xx with its reason) used to show the server's English, "HTTP 403", or, for a
// 409, "the result could not be confirmed" although nothing had been saved. It now says what was not done and why,
// in the reader's language, and keeps the server's own text only as a tooltip. A 5xx still says the outcome is
// unknown.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const read = (f) => readFileSync(new URL('./' + f, import.meta.url), 'utf8');
function load(lang, files) {
  const c = vm.createContext({ bl: (x) => x[lang] });
  for (const f of ['dlplibrary.js', ...files]) vm.runInContext(read(f), c);
  return c;
}
const answer = (status, error, extra = {}) => ({ ok: false, status, body: { error, ...extra } });

test('a refusal says what was not done and why, in Japanese, with the server text kept for the tooltip', () => {
  const c = load('ja', []);
  const cases = [
    [answer(403, 'DLP is not licensed for this tenant'), 'save', '保存できませんでした。このテナントでは DLP を使えません。'],
    [answer(403, 'admin permission admin.dlp.write is required'), 'save', '保存できませんでした。この変更をする権限がありません。'],
    [answer(403, '"tenant_x" has not delegated its management to the operator, so admin permission admin.dlp.write is not yours inside it.'), 'delete', 'このテナントから運用を任されていないため、削除できません。'],
    [answer(409, 'the organization changed; reload the list before editing'), 'save', '保存できませんでした。テナントが切り替わりました。一覧を再読み込みしてから編集してください。'],
    [answer(400, 'decode dlp classifiers: unexpected EOF'), 'save', '入力した内容を受け付けませんでした。内容を確かめてください。'],
    [{ ok: false, status: 403, body: {} }, 'delete', '削除できませんでした。この変更をする権限がありません。'],
  ];
  for (const [response, verb, message] of cases) {
    const refusal = c.dlpRefusal(response, verb);
    assert.equal(refusal.message, message);
    assert.equal(refusal.detail, response.body.error || 'HTTP ' + response.status);
    assert.doesNotMatch(refusal.message, /HTTP|admin\.|[A-Za-z]{4,}/);
  }
});

test('an identifier in use is refused in Japanese, naming the DLP policies and what to do first', () => {
  const c = load('ja', []);
  const inUse = (policies, rules) => answer(409, 'identifier project_code is used by DLP policies; remove it from them before renaming or deleting it',
    { code: 'identifier_in_use', identifiers: ['project_code'], policies, rules });
  assert.equal(c.dlpRefusal(inUse(['Paused', 'Protect'], null), 'delete').message,
    '「project_code」を削除できませんでした。DLP ポリシー（Paused、Protect）が使っています。先にそのポリシーから外してください。');
  assert.equal(c.dlpRefusal(inUse(['Protect'], null), 'save').message,
    '保存できませんでした。「project_code」は DLP ポリシー（Protect）が使っているため、名前を変えられません。新しい名前の識別子を追加して、そのポリシーで選び直してから、「project_code」を削除してください。');
  assert.equal(c.dlpRefusal(inUse(null, ['dlpr_upload']), 'delete').message,
    '「project_code」を削除できませんでした。API で設定した DLP ルール（1件）が使っています。先にそのルールから外してください。');
  const refusal = c.dlpRefusal(inUse(['Protect'], null), 'delete');
  assert.equal(refusal.inUse, true);
  assert.doesNotMatch(refusal.message, /テナントが切り替わりました|再読み込み/);
});

test('the server refusing a pattern is told in the words the form uses for the same rule', () => {
  for (const lang of ['en', 'ja']) {
    const c = load(lang, ['dlpclassifiers.js']);
    const said = (raw) => c.dlpRefusal(answer(400, 'invalid classifiers: ' + raw), 'save', c.dlpClassifierRefusalReason).message;
    const notSaved = lang === 'ja' ? '保存できませんでした。' : 'Not saved. ';
    assert.equal(said('dlp: regex classifier "x": unbounded repetition is unsupported in streaming classifiers'), notSaved + c.dlpPatternMessage('unbounded'));
    assert.equal(said('dlp: regex classifier "x" matches the empty string (too broad)'), notSaved + c.dlpPatternMessage('empty'));
    assert.equal(said('dlp: regex classifier "x": position anchors and word boundaries are unsupported in streaming classifiers'), notSaved + c.dlpPatternMessage('anchor'));
    assert.equal(said('dlp: regex classifier "x" can match more than 512 bytes; streaming detection cannot enforce it'), notSaved + c.dlpPatternMessage('wide'));
    assert.equal(said('dlp: classifier name "email" is a reserved built-in identifier'), notSaved + c.dlpLibraryReservedError());
    assert.equal(said('dlp: keyword "X" in classifier "x" exceeds 128 chars'), notSaved + (lang === 'ja' ? 'キーワードは1つ128バイト（半角で128文字）までです。' : 'A keyword can be at most 128 bytes (128 ASCII characters).'));
    assert.equal(said('dlp: keyword classifier "x" exceeds 256 entries'), notSaved + (lang === 'ja' ? 'キーワードは256件までです。' : 'Up to 256 different keywords.'));
  }
});

test('a refused dataset names the value by its place in the list, never by its content', () => {
  const c = load('ja', ['dlpfingerprints.js']);
  const said = (raw) => c.dlpRefusal(answer(400, raw), 'save', c.dlpFingerprintRefusalReason).message;
  assert.equal(said('invalid fingerprint dataset: value 3 must be a single ASCII token using letters, digits, or - _ . @ +'),
    '保存できませんでした。3番目の値に、使えない文字があります。使えるのは半角英数字と - _ . @ + だけで、空白は使えません。');
  assert.equal(said('invalid fingerprint dataset: value 2 exceeds the 128-byte token limit'), '保存できませんでした。2番目の値が長すぎます。半角で128文字までです。');
  assert.equal(said('invalid fingerprint dataset: supply at least one supported value of five or more characters after normalization; use Delete to remove a dataset'),
    '保存できませんでした。使える値がありません。- と _ を除いて5文字以上の値を、1つ以上入力してください。');
});

test('a refused policy says why; an unanswered one says the outcome is unknown', () => {
  const c = load('ja', ['dlppolicies.js']);
  const refused = c.dlpPolicyAnswerError(answer(400, 'unknown identifier "old_custom" (not a built-in, custom identifier, or EDM dataset)'), 'save');
  assert.equal(refused.message, '保存できませんでした。選んだ識別子のなかに、「機密データ」にないものがあります。選択を外すか、「機密データ」で作り直してください。');
  assert.equal(refused.readerWords, true);
  const unknown = c.dlpPolicyAnswerError(answer(503, 'DLP policy save was not confirmed; reload before retrying'), 'save');
  assert.match(unknown.message, /^反映されたかどうか確かめられませんでした。「DLP ポリシー」を開き直して/);
  assert.equal(unknown.detail, 'DLP policy save was not confirmed; reload before retrying');
  const deleteRefused = c.dlpPolicyAnswerError(answer(403, 'admin permission admin.dlp.write is required'), 'delete');
  assert.equal(deleteRefused.message, '削除できませんでした。この変更をする権限がありません。');
  const lost = c.dlpPolicyAnswerError(null, 'delete');
  assert.match(lost.message, /^反映されたかどうか確かめられませんでした。「DLP ポリシー」を開き直して/);
});

test('a library list that failed to load is named in the reader\'s words, not as "classifiers: HTTP 503"', () => {
  const c = load('ja', ['dlppolicies.js']);
  assert.throws(() => c.dlpEditorList({ ok: false, status: 503 }, 'classifiers', () => true), { message: 'カスタム識別子を読み込めませんでした。' });
  assert.throws(() => c.dlpEditorList({ ok: false, status: 403 }, 'datasets', () => true), { message: '完全一致データを見る権限がありません。' });
  assert.throws(() => c.dlpEditorList({ ok: true, body: {} }, 'policies', () => true), { message: 'DLP ポリシーを読み込めませんでした。' });
});

test('the library editors put the refusal in the form, and a 409 asks for a reload because nothing was saved', async () => {
  const states = [], modals = [], fields = {}, buttons = [];
  const el = (tag, props = {}, children = []) => {
    const n = { tag, ...props, style: {}, isConnected: true, children: [].concat(children), appendChild(c) { this.children.push(c); }, querySelectorAll: () => [], scrollIntoView() {} };
    if (tag === 'button') buttons.push(n);
    return n;
  };
  let reply = answer(409, 'the organization changed; reload the list before editing');
  const context = vm.createContext({
    el, bl: (x) => x.ja, operateTenant: 'tenant', idpSession: { permissions: ['admin.dlp.write'] },
    freshRender: (h) => { const seq = h.seq = (h.seq || 0) + 1; return () => seq === h.seq; },
    uiState: (_node, state, message) => states.push({ state, message }), emptyBox: () => el('div'), simpleTable: () => el('table'), uiBadge: () => el('span'),
    uiToast() {}, uiConfirm: async () => true,
    uiField: (o) => { const f = { value: o.value || '', el: { querySelector: () => ({ addEventListener() {} }) }, get() { return this.value; }, validate: () => true, focus() {}, setError() {} }; fields[o.name] = f; return f; },
    uiModal: (o) => { const m = { ...o, closed: false, close() { this.closed = true; } }; modals.push(m); return m; },
    apiFetch: async (method, path) => {
      if (path === '/admin/tenant') return { ok: true, status: 200, body: { tenant_id: 'tenant' } };
      if (method === 'GET') return { ok: true, status: 200, body: { tenant_id: 'tenant', values: [] } };
      return reply;
    },
  });
  vm.runInContext(read('dlplibrary.js'), context);
  vm.runInContext(read('dlpallowlist.js'), context);
  await context.renderDLPAllowlistView(el('div'));
  buttons.find((b) => b.text === '+ 値を追加').onClick();
  fields.value.value = 'TEST-VALUE';
  const modal = modals.at(-1), alert = modal.body.find((n) => n.role === 'alert');
  await modal.footer.find((b) => b.text === '追加').onClick();
  assert.equal(alert.textContent, '保存できませんでした。テナントが切り替わりました。一覧を再読み込みしてから編集してください。');
  assert.equal(alert.title, 'the organization changed; reload the list before editing');
  assert.equal(states.at(-1).state, 'error');
  assert.equal(states.at(-1).message, alert.textContent);
  assert.doesNotMatch(alert.textContent, /確かめられません|確認できません/);
});
