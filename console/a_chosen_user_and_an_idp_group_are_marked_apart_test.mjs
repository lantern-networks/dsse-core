// Found 2026-12-10 by a Japanese reader: every chosen identity source carried the one mark "Person / group", which
// in Japanese reads as the single IT word "user group". A user and an IdP group are different sources.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('./rules.js', import.meta.url), 'utf8');

test('a chosen user and a chosen IdP group carry different marks', () => {
  const start = src.indexOf('const addSubjectRow = (s) => {');
  assert.ok(start >= 0, 'addSubjectRow draws a chosen source');
  const end = src.indexOf('} else if (s.kind === "agent")', start);
  assert.ok(end > start, 'the identity branch comes before the agent branch');
  const identityBranch = src.slice(start, end);
  assert.match(identityBranch, /IDUSER_PREFIX/);
  assert.match(identityBranch, /ja: "ユーザー"/);
  assert.match(identityBranch, /ja: "IdP グループ"/);
  assert.doesNotMatch(identityBranch, /ja: "ユーザー・グループ"/);
});
