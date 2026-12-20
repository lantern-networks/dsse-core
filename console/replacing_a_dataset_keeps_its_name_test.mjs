// "Replace…" opened the dataset form with the name editable, so a changed name saved a second dataset and left the
// one being "replaced" as it was. Replacing now keeps the name: the field is read-only and says the values replace
// all of the dataset's values. Adding a dataset still takes a name.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

async function screen() {
  const fields = {}, inputs = {}, buttons = [], modals = [], writes = [];
  const el = (tag, props = {}, children = []) => {
    const node = { tag, ...props, children: [].concat(children), style: {}, querySelectorAll: () => [], appendChild(c) { this.children.push(c); }, scrollIntoView() {} };
    if (tag === 'button') buttons.push(node);
    return node;
  };
  const context = vm.createContext({
    el, bl: (x) => x.en, idpSession: { permissions: ['admin.dlp.read', 'admin.dlp.write'] }, uiState() {}, uiToast() {}, uiConfirm: async () => true,
    freshRender: (host) => { const n = host.sequence = (host.sequence || 0) + 1; return () => host.sequence === n; },
    emptyBox: () => el('div'), simpleTable: () => el('table'), uiBadge: () => el('span'),
    uiField: (opts) => {
      const input = inputs[opts.name] = { readOnly: false };
      const field = { opts, value: opts.value || '', el: { querySelector: () => input }, get() { return this.value; }, focused: false,
        validate() { return !opts.validate || !opts.validate(this.value); }, focus() { this.focused = true; }, setError() {} };
      fields[opts.name] = field;
      return field;
    },
    uiModal: (opts) => { const m = { ...opts, closed: false, close() { this.closed = true; } }; modals.push(m); return m; },
    apiFetch: async (method, path, body) => {
      if (path === '/admin/tenant') return { ok: true, status: 200, body: { tenant_id: 'tenant' } };
      if (method === 'GET') return { ok: true, status: 200, body: { tenant_id: 'tenant', datasets: [{ name: 'customer_record', count: 3 }] } };
      writes.push(body);
      return { ok: true, status: 200, body: { tenant_id: 'tenant', dataset: { name: body.name, count: 2 }, datasets: [{ name: body.name, count: 2 }] } };
    },
  });
  vm.runInContext(readFileSync(new URL('./dlplibrary.js', import.meta.url), 'utf8'), context);
  vm.runInContext(readFileSync(new URL('./dlpfingerprints.js', import.meta.url), 'utf8'), context);
  await context.renderDLPFingerprintsView(el('div'));
  await new Promise((r) => setImmediate(r));
  return { fields, inputs, buttons, modals, writes };
}

test('Replace keeps the dataset name and says the values replace all of it', async () => {
  const s = await screen();
  s.buttons.find((b) => b.text === 'Replace…').onClick();
  assert.equal(s.modals.at(-1).title, 'Replace dataset');
  assert.equal(s.fields.name.value, 'customer_record');
  assert.equal(s.inputs.name.readOnly, true);
  assert.equal(s.fields.name.opts.hint, "The name stays the same. The values you enter replace all of this dataset's values.");
  assert.equal(s.fields.values.focused, true);
  s.fields.values.value = 'CUST-100482\nCUST-100915';
  await s.modals.at(-1).footer.find((b) => b.text === 'Fingerprint').onClick();
  assert.equal(s.writes.length, 1);
  assert.equal(s.writes[0].name, 'customer_record');
});

test('Add still asks for a name, and refuses a built-in identifier\'s name before sending', async () => {
  const s = await screen();
  s.buttons.find((b) => b.text === '+ Add dataset').onClick();
  assert.equal(s.inputs.name.readOnly, false);
  assert.equal(s.fields.name.focused, true);
  s.fields.name.value = 'email';
  s.fields.values.value = 'CUST-100482';
  await s.modals.at(-1).footer.find((b) => b.text === 'Fingerprint').onClick();
  assert.equal(s.writes.length, 0);
});
