import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// Found on the help walk (2026-12-14): creating an organization offered no Auckland, while editing it and Tenant
// Settings did. Every place an organization's zone is chosen offers the one list Tenant Settings keeps.
const settings = readFileSync(new URL('./tenantsettings.js', import.meta.url), 'utf8');
const wizard = readFileSync(new URL('./organizationwizard.js', import.meta.url), 'utf8');
const organizations = readFileSync(new URL('./organizations.js', import.meta.url), 'utf8');
const slice = (src, start, end) => { const i = src.indexOf(start); assert.ok(i >= 0, start); return src.slice(i, src.indexOf(end, i) + end.length); };

test('creating an organization offers the same zones as editing it and Tenant Settings', () => {
  const ctx = vm.createContext({});
  vm.runInContext(slice(settings, 'const _TZ_COMMON = [', '];'), ctx);
  vm.runInContext(slice(wizard, 'function wizardZones()', '\n}\n'), ctx);
  const common = vm.runInContext('JSON.stringify(_TZ_COMMON)', ctx);
  assert.equal(vm.runInContext('JSON.stringify(wizardZones())', ctx), common);
  assert.ok(JSON.parse(common).includes('Pacific/Auckland'));
  assert.doesNotMatch(wizard, /WIZARD_ZONES/);
  assert.doesNotMatch(organizations, /WIZARD_ZONES/);
});
