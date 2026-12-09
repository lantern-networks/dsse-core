import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

const app = readFileSync(new URL('./app.js', import.meta.url), 'utf8');

function notice(restores, now, dismissed) {
  const start = app.indexOf('const RESTORE_NOTICE_DAYS');
  const end = app.indexOf('const RESTORE_NOTICE_KEY', start);
  const context = {Date};
  vm.runInNewContext(app.slice(start, end) + '\nthis.f = deploymentRestoreNotice;', context);
  return context.f(restores, Date.parse(now), dismissed);
}

const restored = {restore_id: 'restore-1', backup_taken_at: '2026-12-01T03:00:00Z', completed_at: '2026-12-01T04:00:00Z'};

test('a finished restore is said, with the moment the deployment went back to', () => {
  const n = notice([restored], '2026-12-02T00:00:00Z', []);
  assert.equal(n.id, 'restore-1');
  assert.equal(n.takenAt, '2026-12-01T03:00:00Z');
});

test('the latest finished restore is the one said', () => {
  const later = {restore_id: 'restore-2', backup_taken_at: '2026-12-05T03:00:00Z', completed_at: '2026-12-05T04:00:00Z'};
  assert.equal(notice([later, restored], '2026-12-06T00:00:00Z', []).id, 'restore-2');
});

test('nothing is said when there was no restore, one is unfinished, it was closed, or it is a month old', () => {
  assert.equal(notice([], '2026-12-02T00:00:00Z', []), null);
  assert.equal(notice([{restore_id: 'r', backup_taken_at: '2026-12-01T03:00:00Z'}], '2026-12-02T00:00:00Z', []), null);
  assert.equal(notice([restored], '2026-12-02T00:00:00Z', ['restore-1']), null);
  assert.equal(notice([restored], '2027-01-05T00:00:00Z', []), null);
});

test('the notice is asked for when the Console is built', () => {
  assert.ok(app.indexOf('refreshModeBanner();\n  showDeploymentRestoreNotice();') >= 0,
    'showDeploymentRestoreNotice is not called where the banners are drawn');
});

function enrolledAfter(devices, takenAt) {
  const start = app.indexOf('function devicesEnrolledAfterTheBackup');
  const end = app.indexOf('const RESTORE_NOTICE_KEY', start);
  const context = {Date};
  vm.runInNewContext(app.slice(start, end) + '\nthis.f = devicesEnrolledAfterTheBackup;', context);
  return Array.from(context.f(devices, takenAt));
}

test('the devices listed are the ones whose certificate was issued after the backup', () => {
  const devices = [
    {identity: 'laptop-new', issued_at: '2026-12-01T05:00:00Z'},
    {identity: 'laptop-just-after', issued_at: '2026-12-01T02:55:00Z'},
    {identity: 'removed-long-ago', issued_at: '2026-11-01T00:00:00Z'},
  ];
  assert.deepEqual(enrolledAfter(devices, '2026-12-01T03:00:00Z'), ['laptop-just-after', 'laptop-new']);
  assert.deepEqual(enrolledAfter([], '2026-12-01T03:00:00Z'), []);
});

// The restore is recorded on the control plane. Asked of an Edge it was always "no restore" (2026-12-05).
test('the restore and the refused devices are read from the control plane', () => {
  const start = app.indexOf('const CP_AUTHORED_READS = [');
  const end = app.indexOf('\n}\n', app.indexOf('function cpAuthoredRead(method, path)')) + 3;
  const context = {};
  vm.runInNewContext(app.slice(start, end) + '\nthis.f = cpAuthoredRead;', context);
  assert.equal(context.f('GET', '/admin/deployment-restore'), true);
  assert.equal(context.f('GET', '/admin/refused-devices'), true);
  assert.equal(context.f('GET', '/admin/inspection-posture'), true, 'the extraction reads the real list');
  assert.equal(context.f('GET', '/admin/never-a-route'), false, 'the extraction reads the real function');
});
