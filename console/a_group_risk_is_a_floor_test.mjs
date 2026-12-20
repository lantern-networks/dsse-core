// A device group's risk is a floor: its devices are treated at least at that risk (max of the device's own and the
// group's). The group forms say so, and a device row whose risk comes from its group says that too (0.5.2, decision C11).
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

const source = readFileSync(new URL('./devices.js', import.meta.url), 'utf8');
function load(lang) {
  const fields = {};
  const node = (tag, props = {}, children = []) => ({tag, ...props, children: [].concat(children), addEventListener() {}});
  const context = vm.createContext({
    bl: (x) => x[lang], el: node, uiBadge: (text, tone) => node('badge', {text, tone}),
    uiField: (spec) => { fields[spec.name] = spec; return {el: node('field'), get: () => spec.value, validate: () => true, focus() {}, setError() {}}; },
    document: {body: {appendChild() {}}},
  });
  vm.runInContext(source, context);
  return {context, fields};
}

for (const lang of ['en', 'ja']) {
  const floor = lang === 'en' ? 'High (group floor)' : '高（グループの下限）';
  const statement = lang === 'en' ? 'Devices in this group are treated at least at this risk.' : 'このグループの端末は、少なくともこのリスクとして扱われます。';

  test(`the group forms say the group's risk is a floor (${lang})`, () => {
    const {context, fields} = load(lang);
    context.openCreateGroupForm(() => {});
    assert.equal(fields.risk.hint, statement);
    context.openEditGroupForm({name: 'tokyo-lab', risk: 'high'}, () => {});
    assert.equal(fields.risk.hint, statement);
  });

  test(`a device row marks a risk that comes from its group (${lang})`, () => {
    const {context} = load(lang);
    const cell = (sev, grp, eff, readable = true) => context.deviceRiskCell(eff, context.deviceRiskFromGroup(sev, grp, eff, readable), 'tokyo-lab');
    // The group's floor is above the device's own: the effective risk is the group's, and the row says so.
    const raised = cell(undefined, 'high', 'high');
    assert.equal(raised.text, floor);
    assert.equal(raised.tone, 'danger');
    assert.match(raised.title, /tokyo-lab/);
    assert.equal(cell('medium', 'high', 'high').text, floor);
    // The device's own risk is the same or higher: it is the device's, unmarked.
    assert.equal(cell('high', 'high', 'high').text, lang === 'en' ? 'High' : '高');
    assert.equal(cell('critical', 'high', 'critical').text, lang === 'en' ? 'Critical' : '重大');
    // No group risk, or the device's own risk could not be read: nothing is claimed about where it came from.
    assert.equal(cell('high', '', 'high').text, lang === 'en' ? 'High' : '高');
    assert.equal(cell(undefined, 'high', 'high', false).text, lang === 'en' ? 'High' : '高');
    // A device at Normal with no floor stays Normal; an unread risk stays Unknown.
    assert.equal(cell(undefined, '', 'none').text, lang === 'en' ? 'Normal' : '通常');
    assert.equal(cell(undefined, 'high', 'unknown', false).text, lang === 'en' ? 'Unknown' : '不明');
  });
}
