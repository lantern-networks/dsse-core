import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import test from 'node:test';

// Found on the help walk (2026-12-14): the operator's Overview shows the DSSE Edges, and its intro did not say so.
test('the operator overview intro names the DSSE Edges it shows', () => {
  const src = readFileSync(new URL('./operatorhome.js', import.meta.url), 'utf8');
  const intro = src.slice(src.indexOf('class: "ui-view-desc"'), src.indexOf('}) }),', src.indexOf('class: "ui-view-desc"')));
  assert.match(intro, /en: "[^"]*DSSE Edges[^"]*"/);
  assert.match(intro, /ja: "[^"]*DSSE Edge[^"]*"/);
});
