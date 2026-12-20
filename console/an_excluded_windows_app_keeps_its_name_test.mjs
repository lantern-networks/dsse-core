import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// Found on the help walk (2026-12-14): a Windows device excluding signed:tailscaled.exe, signed:tailscale-ipn.exe
// and ssh.exe showed three chips that each read "exe".
const source = readFileSync(new URL('./devices.js', import.meta.url), 'utf8');
const start = source.indexOf('function shortApp');
const end = source.indexOf('\n}\n', start) + 3;
const context = vm.createContext({});
vm.runInContext(source.slice(start, end) + '\nglobalThis.__short = shortApp;', context);
const short = (a) => context.__short(a);

test('a Windows app keeps its file name', () => {
  assert.equal(short('signed:tailscaled.exe'), 'tailscaled.exe');
  assert.equal(short('signed:tailscale-ipn.exe'), 'tailscale-ipn.exe');
  assert.equal(short('ssh.exe'), 'ssh.exe');
  assert.equal(short('C:\\Program Files\\Git\\mingw64\\libexec\\git-core\\git-remote-https.exe'), 'git-remote-https.exe');
});

test('a macOS signing identifier is still shown by its last part', () => {
  assert.equal(short('com.tailscale.ipn.macsys'), 'macsys');
  assert.equal(short('/Applications/Tailscale.app/Contents/MacOS/Tailscale'), 'Tailscale');
});

test('a publisher keeps its whole name', () => {
  assert.equal(short('publisher:Anthropic, PBC'), 'Anthropic, PBC');
});
