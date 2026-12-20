// Observed on devices → By AppID: each excluded app says the oldest and the newest of the device reports its count
// rests on (0.5.2). "3 devices" read the same whether those devices reported a minute or a week ago.
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

const source = readFileSync(new URL('./steerexcl.js', import.meta.url), 'utf8');

function render(lang, apps) {
  const nodes = [];
  const el = (tag, props = {}, children = []) => {
    const n = {tag, ...props, children: [], appendChild(x) { if (x) this.children.push(x); }};
    Object.defineProperty(n, 'innerHTML', {set() { this.children = []; }});
    for (const ch of [children].flat()) if (ch) n.children.push(ch);
    nodes.push(n);
    return n;
  };
  const c = vm.createContext({
    el, bl: (x) => x[lang], uiBadge: (text) => el('span', {text}), uiState: () => {},
    window: {dsseFormatTime: (d) => 'T' + d.toISOString().slice(0, 16)},
    apiFetch: async (method, path) => {
      assert.equal(path, '/admin/steer-exclusions/observed/by-app?limit=100');
      return {ok: true, status: 200, body: {apps, device_total: 3}};
    },
  });
  vm.runInContext(source, c);
  return {c, nodes};
}

const apps = [
  {app_id: 'com.rogue.app', device_count: 1, class: 'unmanaged', oldest_report_at: '2026-12-20T10:00:00Z', newest_report_at: '2026-12-20T10:00:00Z'},
  {app_id: 'com.admin.app', device_count: 3, class: 'admin', oldest_report_at: '2026-12-13T09:30:00Z', newest_report_at: '2026-12-20T11:45:00Z'},
  {app_id: 'com.old.app', device_count: 1, class: 'floor'},
];

for (const [lang, oldest, newest] of [['en', 'Oldest report', 'Newest report'], ['ja', '最も古い報告', '最も新しい報告']]) {
  test('each excluded app shows its oldest and newest report (' + lang + ')', async () => {
    const {c, nodes} = render(lang, apps);
    await c.renderSteerExclByApp({appendChild() {}, set innerHTML(_) {}}, {});
    const heads = nodes.filter((n) => n.tag === 'th').map((n) => n.text);
    assert.deepEqual(heads.slice(-2), [oldest, newest]);
    const rows = nodes.filter((n) => n.tag === 'tr' && n.class === 'ui-row-clickable')
      .map((r) => r.children.filter((td) => td.tag === 'td').map((td) => td.text ?? td.children[0]?.text));
    assert.deepEqual(rows.map((r) => r.slice(-2)), [
      ['T2026-12-20T10:00', 'T2026-12-20T10:00'],
      ['T2026-12-13T09:30', 'T2026-12-20T11:45'],
      ['—', '—'],
    ]);
  });
}
