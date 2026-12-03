'use strict';

const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const fs = require('fs');

const m = require('../matcher.js');
const { readJsonl, scoreRule } = require('../run.js');

const RULES_DIR = path.join(__dirname, '..', 'rules');

// ---------------------------------------------------------------------------
// Value matching
// ---------------------------------------------------------------------------

test('wildcardToRegex treats * and ? as wildcards and escapes the rest', () => {
  assert.ok(m.wildcardToRegex('*.apk').test('payload.apk'));
  assert.ok(m.wildcardToRegex('sel?ction').test('selection'));
  assert.ok(!m.wildcardToRegex('*.apk').test('payload.apkx'));
  assert.ok(m.wildcardToRegex('a.b').test('a.b'));
  assert.ok(!m.wildcardToRegex('a.b').test('axb'), 'a literal dot must not match any char');
  assert.ok(m.wildcardToRegex('BANK').test('bank'), 'matching is case-insensitive');
});

test('matchFieldSpec applies contains modifier', () => {
  const event = { CommandLine: 'tool.exe --inject payload.apk' };
  assert.strictEqual(m.matchFieldSpec(event, 'CommandLine|contains', 'payload.apk'), true);
  assert.strictEqual(m.matchFieldSpec(event, 'CommandLine|contains', 'nothing'), false);
});

test('matchFieldSpec applies startswith and endswith', () => {
  const event = { Image: 'C:\\tools\\BTMob.exe' };
  assert.strictEqual(m.matchFieldSpec(event, 'Image|endswith', '\\BTMob.exe'), true);
  assert.strictEqual(m.matchFieldSpec(event, 'Image|endswith', '\\other.exe'), false);
  assert.strictEqual(m.matchFieldSpec(event, 'Image|startswith', 'c:\\tools'), true);
});

test('matchFieldSpec applies re modifier', () => {
  const event = { query: 'abc-123.xyz' };
  assert.strictEqual(m.matchFieldSpec(event, 'query|re', '^[a-z]+-\\d+\\.'), true);
  assert.strictEqual(m.matchFieldSpec(event, 'query|re', '^\\d+'), false);
});

test('matchFieldSpec |all requires every value; a plain list is OR', () => {
  const event = { CommandLine: 'builder --inject payload.apk' };
  assert.strictEqual(m.matchFieldSpec(event, 'CommandLine|contains|all', ['--inject', '.apk']), true);
  assert.strictEqual(m.matchFieldSpec(event, 'CommandLine|contains|all', ['--inject', '--sign']), false);
  assert.strictEqual(m.matchFieldSpec(event, 'CommandLine|contains', ['--sign', '--inject']), true);
});

test('matchFieldSpec compares stringified values so bool/string parity holds', () => {
  assert.strictEqual(m.matchFieldSpec({ v: true }, 'v', true), true);
  assert.strictEqual(m.matchFieldSpec({ v: 'true' }, 'v', true), true);
});

test('matchFieldSpec supports arrays on the event side', () => {
  const event = { tags: ['alpha', 'beta'] };
  assert.strictEqual(m.matchFieldSpec(event, 'tags', 'beta'), true);
  assert.strictEqual(m.matchFieldSpec(event, 'tags', 'gamma'), false);
});

test('matchFieldSpec reads dotted paths', () => {
  assert.strictEqual(m.matchFieldSpec({ a: { b: 'x' } }, 'a.b', 'x'), true);
});

test('matchFieldSpec returns false for a missing field', () => {
  assert.strictEqual(m.matchFieldSpec({}, 'Nope', 'x'), false);
  assert.strictEqual(m.matchFieldSpec({ Nope: null }, 'Nope', 'x'), false);
});

test('an unknown field modifier throws instead of silently passing', () => {
  assert.throws(
    () => m.matchFieldSpec({ a: 'b' }, 'a|base64', 'x'),
    m.UnsupportedRuleError
  );
});

test('matchSelection requires every key to match (AND semantics)', () => {
  const selection = { 'Image|endswith': '.exe', 'CommandLine|contains': 'x' };
  assert.strictEqual(m.matchSelection({ Image: 'a.exe', CommandLine: 'xyz' }, selection), true);
  assert.strictEqual(m.matchSelection({ Image: 'a.exe', CommandLine: 'abc' }, selection), false);
});

// ---------------------------------------------------------------------------
// Condition parsing
// ---------------------------------------------------------------------------

const sel = {
  one: (e) => e.a === 1,
  two: (e) => e.b === 2,
  other: (e) => e.c === 3,
};

test('condition: single identifier', () => {
  assert.strictEqual(m.parseCondition('one')({ a: 1 }, sel), true);
  assert.strictEqual(m.parseCondition('one')({ a: 9 }, sel), false);
});

test('condition: or / and / not / parentheses', () => {
  assert.strictEqual(m.parseCondition('one or two')({ a: 1, b: 2 }, sel), true);
  assert.strictEqual(m.parseCondition('one and two')({ a: 1, b: 2 }, sel), true);
  assert.strictEqual(m.parseCondition('one and two')({ a: 1 }, sel), false);
  assert.strictEqual(m.parseCondition('not one')({ a: 1 }, sel), false);
  assert.strictEqual(m.parseCondition('not one')({ a: 2 }, sel), true);
  assert.strictEqual(
    m.parseCondition('one or (two and other)')({ a: 9, b: 2, c: 3 }, sel),
    true
  );
  assert.strictEqual(
    m.parseCondition('(one or two) and not other')({ a: 1, c: 3 }, sel),
    false
  );
});

test('condition: quantifiers over a wildcard pattern', () => {
  assert.strictEqual(m.parseCondition('1 of *')({ a: 1 }, sel), true);
  assert.strictEqual(m.parseCondition('2 of *')({ a: 1 }, sel), false);
  assert.strictEqual(m.parseCondition('2 of *')({ a: 1, b: 2 }, sel), true);
  assert.strictEqual(m.parseCondition('all of *')({ a: 1, b: 2 }, sel), false);
  assert.strictEqual(m.parseCondition('all of *')({ a: 1, b: 2, c: 3 }, sel), true);
});

test('condition: "all of" over a pattern that matches nothing is false, not true', () => {
  assert.strictEqual(m.parseCondition('all of nomatch_*')({ a: 1 }, sel), false);
});

test('condition: references to unknown selections raise', () => {
  assert.throws(() => m.parseCondition('missing')({}, sel), /unknown selection/);
});

test('condition: malformed input raises', () => {
  assert.throws(() => m.parseCondition('one and'), Error);
  assert.throws(() => m.parseCondition('(one'), Error);
  assert.throws(() => m.parseCondition('one two'), Error);
});

// ---------------------------------------------------------------------------
// Rules on disk
// ---------------------------------------------------------------------------

test('all shipped rules load and carry required metadata', () => {
  const rules = m.loadRules(RULES_DIR);
  assert.ok(rules.length >= 4, 'expected at least 4 rules');

  for (const rule of rules) {
    assert.ok(rule.title, `${rule.file} has a title`);
    assert.ok(rule.id, `${rule.file} has an id`);
    assert.ok(rule.level, `${rule.file} has a level`);
    assert.ok(rule.tags.length > 0, `${rule.file} has ATT&CK tags`);
    assert.ok(Object.keys(rule.logsource).length > 0, `${rule.file} has a logsource`);
  }
});

test('rule ids are unique', () => {
  const ids = m.loadRules(RULES_DIR).map((r) => r.id);
  assert.strictEqual(new Set(ids).size, ids.length);
});

test('logsource must be a subset of the event logsource', () => {
  const rule = m.loadRules(RULES_DIR).find((r) => r.file === 'dns_abuse_tld_c2.yml');
  assert.strictEqual(
    m.logsourceMatches(rule, { logsource: { category: 'dns', product: 'zeek' } }),
    true
  );
  assert.strictEqual(m.logsourceMatches(rule, { logsource: { category: 'proxy' } }), false);
  assert.strictEqual(m.logsourceMatches(rule, {}), false);
});

// ---------------------------------------------------------------------------
// Integration: every rule must reproduce its labelled fixtures exactly
// ---------------------------------------------------------------------------

test('every rule reproduces its labelled fixtures with zero mismatches', () => {
  const rules = m.loadRules(RULES_DIR);
  const failures = [];

  for (const rule of rules) {
    const score = scoreRule(rule);

    if (score.missing) {
      failures.push(`${rule.file}: no fixture file`);
      continue;
    }
    if (score.tp === 0) failures.push(`${rule.file}: no positive case (cannot prove it fires)`);
    if (score.tn === 0) failures.push(`${rule.file}: no negative case (cannot prove it stays quiet)`);
    for (const f of score.failures) {
      failures.push(`${rule.file}: ${f.kind} - ${f.note}`);
    }
  }

  assert.deepStrictEqual(failures, []);
});

test('evaluate returns every rule that fires on an event', () => {
  const rules = m.loadRules(RULES_DIR);
  const hits = m.evaluate(rules, {
    logsource: { category: 'dns' },
    query: 'update-checker-cdn.xyz',
  });
  assert.strictEqual(hits.length, 1);
  assert.strictEqual(hits[0].file, 'dns_abuse_tld_c2.yml');
});

test('fixtures parse as strict JSON with the expected keys', () => {
  const files = fs.readdirSync(path.join(__dirname, '..', 'fixtures'));
  assert.ok(files.length >= 4);

  for (const file of files) {
    const rows = readJsonl(path.join(__dirname, '..', 'fixtures', file));
    assert.ok(rows.length > 0, `${file} is not empty`);
    for (const row of rows) {
      assert.strictEqual(typeof row.expected, 'boolean', `${file}: expected must be boolean`);
      assert.strictEqual(typeof row.event, 'object', `${file}: event must be an object`);
    }
  }
});
