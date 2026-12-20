// The server refuses a custom-identifier pattern that RE2 cannot parse, that matches empty text, that uses a
// position marker or an unbounded repeat, or that can match (or is) more than 512 bytes (dlp.CompileClassifier).
// The form learned this only on saving, and "Try it" counted matches for patterns that would be refused. The
// browser now applies the same rule before saving and before counting. The verdicts below are the server's, taken
// from dlp.CompileClassifier's regex branch run on each pattern.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const library = readFileSync(new URL('./dlplibrary.js', import.meta.url), 'utf8');
const source = readFileSync(new URL('./dlpclassifiers.js', import.meta.url), 'utf8');

function rules(lang = 'en') {
  const c = vm.createContext({ bl: (x) => x[lang] });
  vm.runInContext(library, c);
  vm.runInContext(source, c);
  return c;
}

const serverVerdicts = [
  ['EMP-[0-9]{6}', false, 'ok'], ['[0-9]{4,8}', false, 'ok'], ['(?i)abc', false, 'ok'], ['abc', true, 'ok'],
  ['\\pL{3}', false, 'ok'], ['社員[0-9]{3}', false, 'ok'], ['[[:alpha:]]{2,5}', false, 'ok'], ['\\x{41}{2}', false, 'ok'],
  ['(?P<id>EMP)-\\d{6}', false, 'ok'], ['\\QA+B\\E', false, 'ok'], ['a{1,512}', false, 'ok'], ['(?:ab|cd){1,3}', false, 'ok'],
  ['a+', false, 'unbounded'], ['[0-9]{4,}', false, 'unbounded'], ['a*', false, 'empty'], ['[0-9]{0,6}', false, 'empty'],
  ['a|^', false, 'empty'], ['^EMP', false, 'anchor'], ['EMP$', false, 'anchor'], ['\\bEMP', false, 'anchor'],
  ['a{513}', false, 'wide'], ['.{129}', false, 'wide'], ['k{171}', false, 'ok'], ['k{171}', true, 'wide'],
  ['[a-z]{171}', true, 'wide'], ['\\w{171}', true, 'wide'], ['a'.repeat(513), false, 'long'], ['あ'.repeat(171), false, 'long'],
  ['(a', false, 'syntax'], ['a)', false, 'syntax'], ['[a', false, 'syntax'], ['a**', false, 'syntax'], ['*a', false, 'syntax'],
  ['a{1001}', false, 'syntax'], ['(?:a{100}){20}', false, 'syntax'], ['[z-a]', false, 'syntax'], ['\\1', false, 'syntax'],
  ['(?=a)', false, 'syntax'], ['(?<=a)b', false, 'syntax'], ['\\p{Foo}', false, 'syntax'], ['\\x{D800}', false, 'syntax'],
  ['\\C', false, 'syntax'],
];

test('the browser gives every pattern the verdict the server gives it', () => {
  const c = rules();
  const words = {
    unbounded: c.dlpPatternMessage('unbounded'), empty: c.dlpPatternMessage('empty'), anchor: c.dlpPatternMessage('anchor'),
    wide: c.dlpPatternMessage('wide'), long: c.dlpPatternMessage('long'),
  };
  for (const [pattern, caseInsensitive, verdict] of serverVerdicts) {
    const check = c.dlpPatternCheck(pattern, caseInsensitive);
    if (verdict === 'ok') {
      assert.equal(check.problem, '', pattern);
      assert.ok(check.regex, pattern);
    } else if (verdict === 'syntax') {
      assert.match(check.problem, /^Not a valid pattern: /, pattern);
    } else {
      assert.equal(check.problem, words[verdict], pattern + ' ' + caseInsensitive);
    }
  }
});

test('the sample is counted the way RE2 matches, including case-insensitive letters', () => {
  const c = rules();
  const count = (pattern, ci, text) => [...text.matchAll(c.dlpPatternCheck(pattern, ci).regex)].length;
  assert.equal(count('EMP-[0-9]{6}', false, 'EMP-123456 EMP-12 emp-654321 EMP-654321'), 2);
  assert.equal(count('EMP-[0-9]{6}', true, 'EMP-123456 EMP-12 emp-654321 EMP-654321'), 3);
  assert.equal(count('(?i)k', false, 'k K K'), 3); // RE2 folds the Kelvin sign with k
  assert.equal(count('\\x{41}{2}', false, 'AA aa AAAA'), 3);
  assert.equal(count('\\QA+B\\E', false, 'A+B AAB'), 1);
  assert.equal(count('[[:digit:]]{3}', false, '12 345 6789'), 2);
});

test('the Japanese reasons are in Japanese and name the rule', () => {
  const c = rules('ja');
  assert.equal(c.dlpPatternCheck('[0-9]+', false).problem, '繰り返しには上限が必要です。+、*、{1,} ではなく、{1,20} のように上限を書いてください。');
  assert.equal(c.dlpPatternCheck('^EMP', false).problem, '位置を表す記号（^、$、\\A、\\z、\\b、\\B）は使えません。');
  assert.equal(c.dlpPatternCheck('(EMP', false).problem, '正規表現の書き方に誤りがあります。「(」が閉じていません。');
  assert.equal(c.dlpPatternCheck('a**', false).problem, '正規表現の書き方に誤りがあります。「**」のように、繰り返しの記号は続けて書けません。');
  assert.equal(c.dlpPatternCheck('\\1', false).problem, '正規表現の書き方に誤りがあります。「\\1」は使えません。');
  assert.equal(c.dlpKeywordProblem('ok\n' + 'x'.repeat(129)), '2行目のキーワードが長すぎます。1つ128バイト（半角で128文字）までです。');
  assert.equal(c.dlpKeywordProblem(Array.from({ length: 257 }, (_, i) => 'k' + i).join('\n')), 'キーワードは256件までです。');
  assert.equal(c.dlpKeywordProblem(Array.from({ length: 300 }, () => 'same').join('\n')), '');
});

// The editor itself: "Try it" explains a refusal instead of counting, and Save sends nothing the server refuses.
async function editor(existing = []) {
  const fields = {}, buttons = [], modals = [], writes = [];
  const el = (tag, props = {}, children = []) => {
    const node = { tag, ...props, children: [].concat(children), style: {}, querySelectorAll: () => [], appendChild(c) { this.children.push(c); }, scrollIntoView() {} };
    if (tag === 'button') buttons.push(node);
    return node;
  };
  const context = vm.createContext({
    el, bl: (x) => x.en, idpSession: { permissions: ['admin.dlp.read', 'admin.dlp.write'] }, uiState() {},
    freshRender: (host) => { const n = host.sequence = (host.sequence || 0) + 1; return () => host.sequence === n; },
    emptyBox: () => el('div'), simpleTable: () => el('table'), uiBadge: () => el('span'), uiConfirm: async () => true, uiToast() {},
    uiField: (opts) => {
      const field = { value: opts.value || '', get() { return this.value; }, set(v) { this.value = v; }, focus() {}, setError(m) { this.error = m; },
        validate() { this.error = opts.validate ? opts.validate(this.value) : ''; return !this.error; } };
      field.el = { querySelector: () => ({ addEventListener: (_event, listener) => { field.listener = listener; } }) };
      fields[opts.name] = field;
      return field;
    },
    uiModal: (opts) => { const m = { ...opts, closed: false, close() { this.closed = true; } }; modals.push(m); return m; },
    apiFetch: async (method, path, body) => {
      if (path === '/admin/tenant') return { ok: true, status: 200, body: { tenant_id: 'tenant' } };
      if (method === 'GET') return { ok: true, status: 200, body: { tenant_id: 'tenant', classifiers: existing } };
      writes.push(body);
      return { ok: true, status: 200, body: { tenant_id: 'tenant', classifiers: body.classifiers } };
    },
  });
  vm.runInContext(library, context);
  vm.runInContext(source, context);
  await context.renderDLPClassifiersView(el('div'));
  await new Promise((r) => setImmediate(r));
  buttons.find((b) => b.text === '+ Add identifier').onClick();
  const modal = modals.at(-1);
  return {
    fields, modal, writes, context, save: modal.footer.find((b) => b.text === 'Save'),
    preview: modal.body.find((n) => n && n.class === 'ui-field-hint'),
    saveError: modal.body.find((n) => n && n.role === 'alert'),
  };
}

test('Try it says why a pattern will be refused, and counts only one that will be accepted', async () => {
  const f = await editor();
  f.fields.kind.value = 'regex';
  f.fields.sample.value = 'EMP-123456 EMP-654321 EMP-12';
  f.fields.pattern.value = 'EMP-[0-9]+';
  f.fields.pattern.listener();
  assert.equal(f.preview.textContent, 'This pattern cannot be saved. ' + f.context.dlpPatternCheck('EMP-[0-9]+', false).problem);
  assert.doesNotMatch(f.preview.textContent, /match/);
  f.fields.pattern.value = 'EMP-[0-9]{6}';
  f.fields.sample.listener();
  assert.equal(f.preview.textContent, '2 match(es) in the sample (approximate preview).');
  f.fields.pattern.value = '(?i)emp-[0-9]{6}'; // RE2 syntax a browser RegExp does not accept
  f.fields.pattern.listener();
  assert.equal(f.preview.textContent, '2 match(es) in the sample (approximate preview).');
});

test('Save checks the pattern first and sends nothing the server would refuse', async () => {
  const f = await editor();
  f.fields.name.value = 'employee_id';
  f.fields.kind.value = 'regex';
  for (const refused of ['EMP-[0-9]+', '^EMP-[0-9]{6}', '(EMP', '[0-9]{0,6}']) {
    f.fields.pattern.value = refused;
    await f.save.onClick();
    assert.equal(f.writes.length, 0, refused);
    assert.equal(f.fields.pattern.error, f.context.dlpPatternCheck(refused, false).problem);
  }
  f.fields.pattern.value = '(?P<id>EMP)-\\d{6}';
  await f.save.onClick();
  assert.equal(f.writes.length, 1);
  assert.equal(f.writes[0].classifiers[0].pattern, '(?P<id>EMP)-\\d{6}');
});

test('a built-in identifier name, too long a keyword and a 65th identifier are refused before saving', async () => {
  const f = await editor();
  f.fields.kind.value = 'keyword';
  f.fields.keywords.value = 'BLUEFIN';
  f.fields.name.value = 'email';
  await f.save.onClick();
  assert.equal(f.writes.length, 0);
  assert.equal(f.fields.name.error, 'A built-in identifier already has this name. Choose another.');
  f.fields.name.value = 'project_code';
  f.fields.keywords.value = 'x'.repeat(129);
  await f.save.onClick();
  assert.equal(f.writes.length, 0);
  assert.equal(f.fields.keywords.error, 'Line 1: a keyword can be at most 128 bytes (128 ASCII characters).');

  const full = await editor(Array.from({ length: 64 }, (_, i) => ({ name: 'id' + i, kind: 'keyword', keywords: ['K' + i] })));
  full.fields.name.value = 'project_code';
  full.fields.kind.value = 'keyword';
  full.fields.keywords.value = 'BLUEFIN';
  await full.save.onClick();
  assert.equal(full.writes.length, 0);
  assert.equal(full.saveError.textContent, 'Up to 64 custom identifiers can be defined. Delete one before adding another.');
});
