// Found 2026-12-10 on the feature walk: each row of the Connector Access and Internet Access rule lists showed
// "#10 · rule-<uuid>" under the rule's name. The id is plumbing; the administrator never types or reads it.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('./rules.js', import.meta.url), 'utf8');

test('a rule row names the rule and its priority, never its id', () => {
  const start = src.indexOf('function authoredRow(');
  assert.ok(start >= 0, 'authoredRow is where a rule row is drawn');
  const end = src.indexOf('\nfunction ', start + 1);
  const body = src.slice(start, end);
  const row = body.slice(body.indexOf('return el("tr"'));
  assert.ok(row.startsWith('return el("tr"'), 'the row is drawn by one return');
  assert.doesNotMatch(row, /\br\.id\b/);
  assert.match(row, /ja: "優先度 "/);
});
