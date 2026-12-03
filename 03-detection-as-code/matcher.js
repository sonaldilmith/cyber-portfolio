'use strict';

/**
 * A small Sigma subset evaluator.
 *
 * Implements the parts of the Sigma spec that carry most of the real-world
 * value, and nothing more:
 *
 *   - logsource matching (product / category / service must be a subset)
 *   - selection blocks with field modifiers:
 *       contains, startswith, endswith, re, all, and plain wildcard values
 *   - conditions: and / or / not / parentheses
 *   - aggregation quantifiers: "1 of selection*", "all of selection_*"
 *
 * Deliberately NOT implemented: keyword selections (bare strings), the
 * |base64 / |cidr / |windash modifiers, near/sequence correlation, and
 * aggregation pipelines. A rule using them throws rather than silently
 * mismatching, so a half-supported rule can never look like it passed.
 */

const fs = require('fs');
const path = require('path');
const yaml = require('js-yaml');

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

class UnsupportedRuleError extends Error {}

// ---------------------------------------------------------------------------
// Value matching
// ---------------------------------------------------------------------------

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Sigma plain values use * and ? as wildcards. */
function wildcardToRegex(pattern) {
  const body = pattern
    .split('')
    .map((ch) => (ch === '*' ? '.*' : ch === '?' ? '.' : escapeRegex(ch)))
    .join('');
  return new RegExp(`^${body}$`, 'i');
}

function asArray(value) {
  if (Array.isArray(value)) return value;
  return [value];
}

/** Read a possibly dotted path out of an event. */
function fieldValue(event, field) {
  if (Object.prototype.hasOwnProperty.call(event, field)) return event[field];
  let cur = event;
  for (const part of field.split('.')) {
    if (cur === null || typeof cur !== 'object' || !(part in cur)) return undefined;
    cur = cur[part];
  }
  return cur;
}

const COMPARATORS = {
  contains: (actual, want) => actual.includes(String(want).toLowerCase()),
  startswith: (actual, want) => actual.startsWith(String(want).toLowerCase()),
  endswith: (actual, want) => actual.endsWith(String(want).toLowerCase()),
  re: (actual, want) => new RegExp(want, 'i').test(actual),
  equals: (actual, want) => wildcardToRegex(String(want)).test(actual),
};

const KNOWN_MODIFIERS = new Set(['contains', 'startswith', 'endswith', 're', 'all']);

/**
 * Does one (field|modifiers) : values entry match the event?
 * Returns a boolean, never a matcher.
 */
function matchFieldSpec(event, key, spec) {
  const [field, ...modifiers] = key.split('|');

  for (const mod of modifiers) {
    if (!KNOWN_MODIFIERS.has(mod)) {
      throw new UnsupportedRuleError(`unsupported field modifier "${mod}" in "${key}"`);
    }
  }

  const raw = fieldValue(event, field);
  if (raw === undefined || raw === null) return false;

  // An event field may hold a list; any element may satisfy the comparison.
  const actuals = asArray(raw).map((v) => String(v).toLowerCase());

  const requireAll = modifiers.includes('all');
  const comparator =
    COMPARATORS[modifiers.find((m) => m !== 'all')] || COMPARATORS.equals;

  const wants = asArray(spec);

  const testOne = (want) => actuals.some((actual) => comparator(actual, want));

  return requireAll ? wants.every(testOne) : wants.some(testOne);
}

/** A selection block is an AND across its keys. */
function matchSelection(event, selection) {
  if (!selection || typeof selection !== 'object' || Array.isArray(selection)) {
    throw new UnsupportedRuleError(
      'keyword selections (lists of bare strings) are not supported'
    );
  }
  return Object.entries(selection).every(([key, spec]) => matchFieldSpec(event, key, spec));
}

// ---------------------------------------------------------------------------
// Condition parser
// ---------------------------------------------------------------------------

const IDENT = /^[A-Za-z_][A-Za-z0-9_*?]*$/;

function tokenize(condition) {
  const tokens = [];
  const re = /\s*(\(|\)|[A-Za-z_][A-Za-z0-9_*?]*|\d+|\*+)/y;
  let m;
  let last = 0;

  while (last < condition.length) {
    re.lastIndex = last;
    m = re.exec(condition);
    if (!m) {
      if (/^\s*$/.test(condition.slice(last))) break;
      throw new Error(`cannot parse condition near: "${condition.slice(last, last + 20)}"`);
    }
    tokens.push(m[1]);
    last = re.lastIndex;
  }
  return tokens;
}

/**
 * Recursive-descent parser producing a predicate tree.
 *
 *   expr  := term ('or' term)*
 *   term  := factor ('and' factor)*
 *   factor:= 'not' factor | '(' expr ')' | quantifier | identifier
 *   quant := (NUMBER|'all') 'of' pattern
 */
function parseCondition(condition) {
  const tokens = tokenize(condition);
  let pos = 0;

  const peek = () => tokens[pos];
  const eat = () => tokens[pos++];

  function parseExpr() {
    let left = parseTerm();
    while (peek() && peek().toLowerCase() === 'or') {
      eat();
      const right = parseTerm();
      const l = left;
      left = (ev, sel) => l(ev, sel) || right(ev, sel);
    }
    return left;
  }

  function parseTerm() {
    let left = parseFactor();
    while (peek() && peek().toLowerCase() === 'and') {
      eat();
      const right = parseFactor();
      const l = left;
      left = (ev, sel) => l(ev, sel) && right(ev, sel);
    }
    return left;
  }

  function parseFactor() {
    const tok = peek();
    if (tok === undefined) throw new Error('unexpected end of condition');

    if (tok.toLowerCase() === 'not') {
      eat();
      const inner = parseFactor();
      return (ev, sel) => !inner(ev, sel);
    }

    if (tok === '(') {
      eat();
      const inner = parseExpr();
      if (eat() !== ')') throw new Error('unbalanced parentheses in condition');
      return inner;
    }

    // quantifier: "1 of selection*" / "all of selection_*"
    if (/^\d+$/.test(tok) || tok.toLowerCase() === 'all') {
      const count = tok.toLowerCase() === 'all' ? Infinity : Number(tok);
      eat();
      if (peek() && peek().toLowerCase() === 'of') eat();
      else throw new Error(`expected "of" after "${tok}" in condition`);
      const pattern = eat();
      if (!pattern || (!IDENT.test(pattern) && !/^[*?]+$/.test(pattern))) {
        throw new Error(`expected a selection pattern after "of", got "${pattern}"`);
      }
      return (ev, sel) => {
        const names = Object.keys(sel).filter((n) => wildcardToRegex(pattern).test(n));
        if (names.length === 0) return false;
        const hits = names.filter((n) => sel[n](ev)).length;
        // "all" must compare against the selection count, not Infinity.
        return count === Infinity ? hits === names.length : hits >= count;
      };
    }

    if (!IDENT.test(tok)) throw new Error(`unexpected token "${tok}" in condition`);
    eat();
    if (tok.toLowerCase() === 'them') {
      return (ev, sel) => Object.values(sel).some((fn) => fn(ev));
    }
    return (ev, sel) => {
      if (!(tok in sel)) {
        throw new Error(`condition references unknown selection "${tok}"`);
      }
      return sel[tok](ev);
    };
  }

  const predicate = parseExpr();
  if (pos !== tokens.length) {
    throw new Error(`trailing tokens in condition: "${tokens.slice(pos).join(' ')}"`);
  }
  return predicate;
}

// ---------------------------------------------------------------------------
// Rule loading and evaluation
// ---------------------------------------------------------------------------

function loadRule(filePath) {
  const doc = yaml.load(fs.readFileSync(filePath, 'utf8'));

  if (!doc || typeof doc !== 'object') throw new Error(`${filePath}: not a YAML mapping`);
  if (!doc.title) throw new Error(`${filePath}: missing required field "title"`);
  if (!doc.detection) throw new Error(`${filePath}: missing required field "detection"`);
  if (!doc.detection.condition) throw new Error(`${filePath}: detection has no condition`);

  const selectionNames = Object.keys(doc.detection).filter(
    (k) => k !== 'condition' && k !== 'timeframe'
  );

  const selections = {};
  for (const name of selectionNames) {
    const block = doc.detection[name];
    selections[name] = (event) => matchSelection(event, block);
  }

  const conditions = asArray(doc.detection.condition).map(parseCondition);
  const condition = (event) =>
    conditions.some((pred) => pred(event, selections));

  return {
    file: path.basename(filePath),
    path: filePath,
    title: doc.title,
    id: doc.id || null,
    level: doc.level || 'medium',
    status: doc.status || 'experimental',
    tags: doc.tags || [],
    logsource: doc.logsource || {},
    detection: condition,
    selectionNames,
  };
}

function loadRules(dir) {
  return fs
    .readdirSync(dir)
    .filter((f) => /\.ya?ml$/i.test(f))
    .sort()
    .map((f) => loadRule(path.join(dir, f)));
}

/** Rule logsource must be a subset of the event's logsource. */
function logsourceMatches(rule, event) {
  const want = rule.logsource || {};
  const have = event.logsource || {};
  return Object.entries(want).every(([k, v]) => String(have[k] || '').toLowerCase() === String(v).toLowerCase());
}

/** Does this rule fire on this event? Never throws for "no match". */
function ruleMatches(rule, event) {
  if (!logsourceMatches(rule, event)) return false;
  return rule.detection(event);
}

/** Run every rule over an event and return the rules that fired. */
function evaluate(rules, event) {
  const hits = [];
  for (const rule of rules) {
    if (ruleMatches(rule, event)) hits.push(rule);
  }
  return hits;
}

module.exports = {
  loadRule,
  loadRules,
  ruleMatches,
  logsourceMatches,
  evaluate,
  parseCondition,
  matchSelection,
  matchFieldSpec,
  wildcardToRegex,
  UnsupportedRuleError,
};
