#!/usr/bin/env node
'use strict';

/**
 * Run the rule set against its labelled fixtures and report accuracy.
 *
 *   node run.js                # accuracy report, exit 1 on any mismatch
 *   node run.js --strict       # also fail on missing/unbalanced fixtures
 *   node run.js --event e.json # which rules fire on one event
 */

const fs = require('fs');
const path = require('path');
const { loadRules, evaluate, ruleMatches } = require('./matcher.js');

const RULES_DIR = path.join(__dirname, 'rules');
const FIXTURES_DIR = path.join(__dirname, 'fixtures');

function readJsonl(file) {
  return fs
    .readFileSync(file, 'utf8')
    .split(/\r?\n/)
    .filter((line) => line.trim() && !line.trim().startsWith('//'))
    .map((line, i) => {
      try {
        return JSON.parse(line);
      } catch (err) {
        throw new Error(`${path.basename(file)}:${i + 1}: invalid JSON - ${err.message}`);
      }
    });
}

function fixturePathFor(rule) {
  const base = path.basename(rule.file).replace(/\.ya?ml$/i, '.jsonl');
  return path.join(FIXTURES_DIR, base);
}

function scoreRule(rule) {
  const fixturePath = fixturePathFor(rule);
  if (!fs.existsSync(fixturePath)) {
    return { rule, missing: true, tp: 0, fp: 0, tn: 0, fn: 0, failures: [] };
  }

  const cases = readJsonl(fixturePath);
  const score = { rule, missing: false, tp: 0, fp: 0, tn: 0, fn: 0, failures: [] };

  for (const { event, expected, note } of cases) {
    const got = ruleMatches(rule, event);
    if (got && expected) score.tp++;
    else if (got && !expected) {
      score.fp++;
      score.failures.push({ kind: 'false positive', note, event });
    } else if (!got && expected) {
      score.fn++;
      score.failures.push({ kind: 'false negative', note, event });
    } else score.tn++;
  }

  return score;
}

function pad(s, n) {
  s = String(s);
  return s.length >= n ? s : s + ' '.repeat(n - s.length);
}

function main(argv) {
  const strict = argv.includes('--strict');
  const eventFlag = argv.indexOf('--event');

  const rules = loadRules(RULES_DIR);

  if (eventFlag !== -1) {
    const file = argv[eventFlag + 1];
    if (!file) {
      console.error('error: --event needs a JSON file');
      return 2;
    }
    const event = JSON.parse(fs.readFileSync(file, 'utf8'));
    const hits = evaluate(rules, event);
    if (hits.length === 0) {
      console.log('no rules fired');
      return 0;
    }
    for (const rule of hits) {
      console.log(`[${rule.level.toUpperCase()}] ${rule.title}  (${rule.file})`);
    }
    return 0;
  }

  const scores = rules.map(scoreRule);

  console.log(
    pad('RULE', 42) + pad('TP', 5) + pad('FP', 5) + pad('TN', 5) + pad('FN', 5) + 'RESULT'
  );
  console.log('-'.repeat(70));

  let problems = 0;
  let missing = 0;
  let noPositives = 0;

  for (const s of scores) {
    const mismatches = s.fp + s.fn;
    problems += mismatches;

    let result = mismatches === 0 ? 'pass' : `${mismatches} mismatch`;
    if (s.missing) {
      result = 'NO FIXTURES';
      missing++;
    } else if (s.tp === 0) {
      result += ' +no positive case';
      noPositives++;
    }

    console.log(
      pad(s.rule.file, 42) +
        pad(s.tp, 5) +
        pad(s.fp, 5) +
        pad(s.tn, 5) +
        pad(s.fn, 5) +
        result
    );
  }

  for (const s of scores) {
    if (s.failures.length === 0) continue;
    console.log(`\n${s.rule.file}:`);
    for (const f of s.failures) {
      console.log(`  ${f.kind}: ${f.note}`);
      console.log(`    ${JSON.stringify(f.event)}`);
    }
  }

  console.log('-'.repeat(70));
  const totalTp = scores.reduce((a, s) => a + s.tp, 0);
  const totalTn = scores.reduce((a, s) => a + s.tn, 0);
  console.log(
    `${rules.length} rules, ${totalTp} true positives, ${totalTn} true negatives, ${problems} mismatches`
  );

  if (problems > 0) {
    console.log('\nFAIL: rule output does not match labelled fixtures');
    return 1;
  }

  if (strict && (missing > 0 || noPositives > 0)) {
    console.log(
      `\nFAIL (strict): ${missing} rule(s) without fixtures, ${noPositives} without a positive case`
    );
    return 1;
  }

  return 0;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = { readJsonl, scoreRule, fixturePathFor };
