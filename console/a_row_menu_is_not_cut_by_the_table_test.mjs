// 0.5.3: the device row's menu was drawn inside the table's scrolling frame, which cut off all but its first items.
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

function open({top, windowHeight = 800, menuHeight = 260}) {
  const listeners = {};
  const el = (tag, attrs = {}, children = []) => ({tag, attrs, style: {}, children: [children].flat().filter(Boolean), handlers: {},
    offsetHeight: menuHeight, setAttribute() {}, contains(x) { return x === this || this.children.includes(x); },
    appendChild(x) { this.children.push(x); x.parent = this; return x; }, remove() { this.parent.children = this.parent.children.filter((c) => c !== this); },
    addEventListener(k, f) { this.handlers[k] = f; }, getBoundingClientRect: () => ({top, bottom: top + 24, right: 1180})});
  const c = vm.createContext({el, bl: (b) => b.en, setTimeout: (f) => f(), document: {documentElement: {clientWidth: 1200}, addEventListener() {}, removeEventListener() {}},
    window: {innerHeight: windowHeight, addEventListener: (k, f) => { listeners[k] = f; }, removeEventListener: (k) => { delete listeners[k]; }}});
  vm.runInContext(readFileSync(new URL('./devices.js', import.meta.url), 'utf8'), c);
  vm.runInContext('deviceMay=()=>true', c);
  const wrap = c.overflowMenu({identity: 'a'}, {}, 'none', '');
  wrap.children[0].handlers.click({stopPropagation() {}});
  return {wrap, menu: () => wrap.children[1], listeners};
}

test('the menu is placed against the window, below the button', () => {
  const css = readFileSync(new URL('./ui.css', import.meta.url), 'utf8');
  assert.match(css, /\.dev-ov-menu \{ position: fixed;/);
  const {style} = open({top: 100}).menu();
  assert.equal(style.top, '128px'); assert.equal(style.right, '20px'); assert.equal(style.bottom, undefined);
});

test('near the bottom of the window it opens upwards', () => {
  const {style} = open({top: 700}).menu();
  assert.equal(style.bottom, '104px'); assert.equal(style.top, undefined);
});

test('scrolling the page closes it; scrolling the menu does not', () => {
  const o = open({top: 100}), menu = o.menu();
  o.listeners.scroll({type: 'scroll', target: menu});
  assert.ok(o.menu());
  o.listeners.scroll({type: 'scroll', target: {}});
  assert.equal(o.menu(), undefined);
  assert.deepEqual(Object.keys(o.listeners), []);
});

// 0.5.3: at 1440 px the Risk heading was one character per line, and the last columns were outside the frame.
test('the device table keeps its headings on one line and wraps what a device reports', () => {
  const css = readFileSync(new URL('./ui.css', import.meta.url), 'utf8');
  assert.match(readFileSync(new URL('./devices.js', import.meta.url), 'utf8'), /class: "ui-table dev-table"/);
  assert.match(css, /\.dev-table th \{ white-space: nowrap; \}/);
  assert.match(css, /\.dev-table \.dev-risk \.ui-badge, \.dev-table \.dev-chip \{ white-space: normal; \}/);
});
