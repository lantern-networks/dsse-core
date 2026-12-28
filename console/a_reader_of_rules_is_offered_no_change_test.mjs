import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

// A role that may only read the rules (Auditor) is refused every change by the server, so no row and no heading of
// the rule screens offers it one. Found by the release feature test on 0.5.3.
const source = readFileSync(new URL('./rules.js', import.meta.url), 'utf8');
const fn = name => { const s = source.indexOf('function ' + name + '('); return source.slice(s, source.indexOf('\n}\n', s) + 3); };

function screen(permissions) {
  let dialog = [];
  const el = (tag, props, children) => {
    const node = {tag, text: props?.text || '', kids: [].concat(children ?? []).filter(k => k != null), appendChild(k) { this.kids.push(k); }};
    return node;
  };
  const word = () => ({tag: 'span', text: '', kids: []});
  const context = vm.createContext({
    el, bl: v => v.en, idpSession: {permissions}, document: {createTextNode: text => ({tag: '#text', text, kids: []})},
    uiBadge: word, accessBadge: word, inspectionBadge: word, statusBadge: word, statusCellFor: word, browserChip: word,
    hasImplJargon: () => false, ruleDisplayName: v => v, ruleAnyText: v => v, ruleExpr: () => '', ruleFlowText: () => '',
    ruleAllowsAgentless: () => false, ruleRiskGateLabel: () => '', inspectionSourceWarningText: () => '', names: () => 'host',
    emptyBox: word, uiModal: asked => { dialog = asked.body; return {close() {}}; },
  });
  vm.runInContext(['rulesMayChange', 'authoredRow', 'builtinHeading', 'builtinRow', 'derivedRow', 'openCertPinDetails'].map(fn).join('\n'), context);
  const offered = node => node.tag === 'button' ? [node.text] : (node.kids || []).flatMap(k => k && typeof k === 'object' ? offered(k) : []);
  const rule = {id: 'r', name: 'n', priority: 1, status: 'active', action: {access: 'allow'}, source: {}, destination: {}, service: {}};
  return {
    rows: () => [
      context.authoredRow(rule, {}, {}, 'egress', ''),
      context.builtinRow({policy_id: 'p', name: 'n', priority: 9, decision: 'allow'}, {}, 'egress', '', []),
      context.derivedRow({kind: 'known_bypass', toggle_kind: 'known_bypass_master', status: 'active'}, {}, 'egress', ''),
      context.derivedRow({kind: 'cert_pin_bypass', toggle_kind: 'cert_pin_revoke', candidate_id: 'c', status: 'active'}, {}, 'egress', ''),
    ].map(offered),
    pinned: () => { context.openCertPinDetails([rule], {}, {}, 'egress', ''); return [...dialog].flatMap(offered); },
  };
}

test('a reader is offered no change on any row', () => {
  const s = screen(['admin.policy.read']);
  assert.deepEqual(s.rows(), [[], [], [], []]);
  assert.deepEqual(s.pinned(), []);
});

test('a role that may change rules is offered every change', () => {
  const s = screen(['admin.policy.write', 'admin.policy_candidates.review']);
  assert.deepEqual(s.rows(), [['Edit', 'Disable', 'Delete'], ['Disable'], ['Disable'], ['Revoke']]);
  assert.deepEqual(s.pinned(), ['Disable', 'Re-intercept']);
});

test('reviewing a pinned site has a permission of its own', () => {
  assert.deepEqual(screen(['admin.policy_candidates.review']).rows(), [[], [], [], ['Revoke']]);
});

test('both headings ask before they offer a new rule', () => {
  const adds = source.split('+ Add rule"').length - 1;
  assert.equal(adds, 3, 'the comment and the two buttons');
  assert.match(source, /_ewTop === "rules" && rulesMayChange\(\)/);
  assert.match(source, /rulesMayChange\(\) \? el\("button", \{ class: "ui-btn ui-btn-primary", text: bl\(\{ en: "\+ Add rule"/);
});
