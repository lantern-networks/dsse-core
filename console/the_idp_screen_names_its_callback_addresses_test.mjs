import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

// The IdP integration screen shows every redirect address the IdP's application must list, so a tenant
// administrator can finish the IdP side alone; with none configured it says so; an older server shows nothing.
const source = readFileSync(new URL('./idp.js', import.meta.url), 'utf8');
const fn = name => { const s = source.indexOf('function ' + name + '('); return source.slice(s, source.indexOf('\n}\n', s) + 3); };
const node = (tag, attrs = {}, children = []) => ({tag, ...attrs, children: [].concat(children || []).filter(Boolean),
  appendChild(c) { this.children.push(c); }, set textContent(v) { this.children = []; },
  get text_all() { return [this.text || ''].concat(this.children.map(c => c.text_all)).join(' '); }});

for (const lang of ['en', 'ja']) {
  test(`the redirect addresses are listed (${lang})`, () => {
    const context = vm.createContext({bl: v => v[lang], el: node});
    vm.runInContext(fn('idpRenderCallbacks'), context);
    const box = node('div');
    context.idpRenderCallbacks(box, ['https://agents-a.example.test/clientless/auth/callback', 'https://agents-b.example.test:8443/clientless/auth/callback']);
    assert.match(box.text_all, /agents-a\.example\.test\/clientless\/auth\/callback/);
    assert.match(box.text_all, /agents-b\.example\.test:8443\/clientless\/auth\/callback/);
    assert.match(box.text_all, lang === 'ja' ? /リダイレクト URI として登録/ : /register every one of these/);
    const none = node('div');
    context.idpRenderCallbacks(none, []);
    assert.match(none.text_all, lang === 'ja' ? /オペレーターに問い合わせて/ : /Ask the operator/);
    const old = node('div');
    context.idpRenderCallbacks(old, undefined);
    assert.equal(old.children.length, 0);
  });
}

test('the list reads the addresses from the IdP list route', () => {
  assert.match(source, /idpRenderCallbacks\(host\.__idpCallbacks, body\.callback_urls\);/);
});
