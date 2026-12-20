// The Japanese glossary keeps 「サイト」 for a site and does not use 「拠点」 (2026-12-10); three sentences on the Sites
// screen still said 拠点 (0.5.2 walk, 2026-12-11). A report window is said in the reader's words (24時間, not 24h).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import vm from 'node:vm';

test('no Console screen says 拠点', () => {
  const dir = new URL('./', import.meta.url);
  const found = readdirSync(dir).filter((f) => f.endsWith('.js'))
    .filter((f) => readFileSync(new URL(f, dir), 'utf8').includes('拠点'));
  assert.deepEqual(found, []);
});

test('the report window buttons are named in the reader\'s language', () => {
  const buttons = [];
  const node = (tag) => { const n = { tag, textContent: '', children: [], setAttribute() {}, addEventListener() {},
    appendChild(c) { this.children.push(c); } }; if (tag === 'button') buttons.push(n); return n; };
  const context = vm.createContext({ bl: (x) => x.ja, window: {}, setTimeout,
    document: { createElement: node, createTextNode: (t) => ({ textContent: t }) } });
  vm.runInContext(readFileSync(new URL('./ui.js', import.meta.url), 'utf8'), context);
  context.uiPeriodSegment('7d', () => {});
  assert.deepEqual(buttons.map((b) => b.textContent), ['24時間', '7日間', '30日間']);
});
