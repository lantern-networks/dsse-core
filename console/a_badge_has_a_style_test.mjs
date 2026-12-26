import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";

const here = new URL("./", import.meta.url);
const read = (name) => readFileSync(new URL(name, here), "utf8");

// "Blocked" was drawn as plain text beside a coloured "Observed": its kind had no style.
test("every badge is given a kind that has a style", () => {
  const styled = new Set([...read("ui.css").matchAll(/\.ui-badge-([a-z]+)/g)].map((m) => m[1]));
  let seen = 0;
  for (const name of readdirSync(here).filter((n) => n.endsWith(".js"))) {
    for (const line of read(name).split("\n").filter((l) => /return uiBadge\(/.test(l))) {
      const kind = line.match(/, "([a-z]+)"\);?\s*$/);
      if (!kind) continue;
      seen++;
      assert.ok(styled.has(kind[1]), `${name}: ${line.trim()}`);
    }
  }
  assert.ok(seen > 10, `only ${seen} badges were read`);
});
