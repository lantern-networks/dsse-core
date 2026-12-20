// The range a report covers (Overview's decisions panel) is said in the tenant's clock and the Console's language,
// like every other time on screen. It used the browser's zone and locale.
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

const source = readFileSync(new URL('./ui.js', import.meta.url), 'utf8');
const load = (language, zone) => {
  const c = vm.createContext({lang: language, window: {dsseTenantTimezone: zone}, document: {}, bl: x => x[language]});
  vm.runInContext(source, c);
  return c;
};

test('a range is read on the tenant\'s clock, not the browser\'s', () => {
  // 2026-12-10 23:30Z is 12月11日 8:30 in Tokyo and 10 Dec 15:30 in Los Angeles.
  assert.equal(load('ja', 'Asia/Tokyo').uiDayRange('2026-12-10T23:30:00Z', '2026-12-11T00:15:00Z'), '12月11日 8:30〜9:15 JST');
  assert.equal(load('en', 'America/Los_Angeles').uiDayRange('2026-12-10T23:30:00Z', '2026-12-11T00:15:00Z'), '10 Dec 15:30 – 16:15 GMT-8');
  assert.equal(load('ja', 'Asia/Tokyo').uiDayRange('2026-12-01T00:00:00Z', '2026-12-08T00:00:00Z'), '12月1日〜12月8日');
  // An unknown zone is read as UTC rather than blanking.
  assert.equal(load('en', 'Not/AZone').uiDayRange('2026-12-10T23:30:00Z', '2026-12-10T23:45:00Z'), '10 Dec 23:30 – 23:45 UTC');
});

test('the first day of the records is read on the same clock', () => {
  const c = load('ja', 'Asia/Tokyo');
  const els = [];
  c.el = (tag, props = {}, children = []) => { const n = {tag, ...props, children}; els.push(n); return n; };
  const note = c.uiCoverageNote({from: '2026-12-01T00:00:00Z', to: '2026-12-08T00:00:00Z', retained_from: '2026-11-30T20:00:00Z'});
  assert.equal(note.text, '12月1日〜12月8日 · 記録の始まり：12月1日');
});
