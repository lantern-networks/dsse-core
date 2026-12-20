import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import test from 'node:test';

// Found on the help walk (2026-12-14): two of the four platform names used half-width parentheses in Japanese
// beside two that used full-width ones.
test('the Japanese platform names use full-width parentheses', () => {
  for (const name of ['./agentreleases.js', './agentprofile.js']) {
    const src = readFileSync(new URL(name, import.meta.url), 'utf8');
    const ja = [...src.matchAll(/ja: "((?:Mac|Windows)[^"]*)"/g)].map((m) => m[1]);
    assert.ok(ja.length >= 4, name);
    for (const label of ja) assert.doesNotMatch(label, /[()]/, `${name}: ${label}`);
  }
});
