import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

// The installed Windows agent keeps the Incoming Connections exceptions as the firewall rules of the group
// "DSSE Server-Initiated" (clients/windows-wfp/steer/inbound_service_windows.go). The screen and its help said the
// opposite until the agent did so; an administrator who believed them would hand out real allows and blocks while
// thinking nothing reached a device. They now say what a device does, and what each choice puts in place or removes.
const source = readFileSync(new URL('./incoming.js', import.meta.url), 'utf8');
const helpEN = readFileSync(new URL('../docs/help/incoming-connections.md', import.meta.url), 'utf8');
const helpJA = readFileSync(new URL('../docs/help/ja/incoming-connections.md', import.meta.url), 'utf8');

const oldCaveat = [
  /does not apply (them|that policy|the exceptions) yet/,
  /does not take them yet/,
  /agent this version installs/,
  /no device('s firewall rules| gets these rules| changes)/,
  /この版でインストールするエージェント/,
  /まだ例外を(適用しません|受け取らない|適用しない)/,
  /どの端末(にも規則は入りません|も変わりません)/,
];

for (const [name, text] of [['the screen', source], ['the English help', helpEN], ['the Japanese help', helpJA]]) {
  test(`${name} no longer says the installed agent does not apply the exceptions`, () => {
    for (const re of oldCaveat) assert.doesNotMatch(text, re);
  });
}

test('the screen says each Windows device keeps the exceptions as the group\'s firewall rules', () => {
  assert.match(source, /each Windows device keeps the exceptions as Windows Defender Firewall inbound rules \(group \\"DSSE Server-Initiated\\"\)/);
  assert.match(source, /登録した例外が、Windows の各端末で Windows Defender ファイアウォールに受信の規則（グループ「DSSE Server-Initiated」）として入ります/);
  assert.match(source, /An exception for a device group goes only to the devices in that group/);
  assert.match(source, /端末グループを指定した例外は、そのグループの端末にだけ入ります/);
});

test('stopping says which rules each device removes and which stay', () => {
  assert.match(source, /Each Windows device removes the rules of the group \\"DSSE Server-Initiated\\"\. The device's own firewall rules stay as they are\./);
  assert.match(source, /Windows の各端末から、グループ「DSSE Server-Initiated」の規則が取り除かれます。端末にもともとある規則は変わりません。/);
  assert.match(helpEN, /Each Windows device removes the rules of the\s+group `DSSE Server-Initiated`; the device's own firewall rules stay as they are\./);
  assert.match(helpJA, /Windows の各端末から、グループ「DSSE Server-Initiated」の規則が取り除かれます。端末にもともとある規則は変わりません。/);
});

test('the help says the devices apply the exceptions while the setting is on', () => {
  assert.match(helpEN, /Each Windows device of this tenant then keeps\s+the registered exceptions as Windows Defender Firewall inbound rules in the group `DSSE Server-Initiated`/);
  assert.match(helpJA, /登録した例外が、このテナントの Windows の各端末で、Windows Defender ファイアウォールに受信の規則（グループ「DSSE Server-Initiated」）として入ります/);
});
