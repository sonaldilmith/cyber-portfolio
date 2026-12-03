# 03 — Detection-as-code

Sigma rules written against labelled event fixtures, with a test harness that
fails the build when a rule's output stops matching what a human said it should do.

**Why this is a real job:** a detection rule with no test is a guess. Rules rot
silently — a field gets renamed, an exporter starts sending `true` as `"true"`,
and the rule quietly stops firing. Nobody notices until an incident is missed.
This practical treats rules like code: versioned, reviewed, and gated in CI.

## The four rules

| Rule | Logsource | Level | ATT&CK |
|------|-----------|-------|--------|
| `win_android_banker_builder.yml` | windows / process_creation | high | T1587.001 |
| `proxy_apk_sideload.yml` | proxy | medium | T1105 |
| `android_overlay_on_banker.yml` | android / overlay | critical | T1417 |
| `dns_abuse_tld_c2.yml` | dns | low | T1071.004 |

They are themed around Android banking-trojan delivery, which is a real and
under-covered detection area: most public Sigma content is Windows-centric, so
sideloaded-APK and overlay-abuse rules are genuinely useful additions.

## How the harness works

`matcher.js` implements a **deliberately small Sigma subset**:

- logsource matching (product / category / service must be a subset of the event's)
- field modifiers: `contains`, `startswith`, `endswith`, `re`, `all`, and `*`/`?` wildcards
- conditions: `and`, `or`, `not`, parentheses
- quantifiers: `1 of selection_*`, `all of selection_*`, `2 of *`, `them`

Anything outside that subset **throws** rather than silently mismatching — a
rule using `|base64` or `|cidr` fails loudly instead of looking like it passed
a test it never really ran. That is the single most important design decision
in this repo.

Each rule has a matching fixture file, `fixtures/<rule-name>.jsonl`, where every
line is one labelled event:

```json
{"event": {"logsource": {"category": "dns"}, "query": "update-checker-cdn.xyz"},
 "expected": true,
 "note": "C2-style host on an abuse-prone TLD"}
```

## Usage

```bash
npm install

node run.js            # accuracy report
node run.js --strict   # CI gate: also fails on a rule with no fixtures or no positive case
npm test               # 23 unit + integration tests

# what would this one event trigger?
node run.js --event fixtures/sample-event.json
```

Report:

```
RULE                                      TP   FP   TN   FN   RESULT
----------------------------------------------------------------------
android_overlay_on_banker.yml             3    0    4    0    pass
dns_abuse_tld_c2.yml                      2    0    4    0    pass
proxy_apk_sideload.yml                    2    0    4    0    pass
win_android_banker_builder.yml            2    0    4    0    pass
----------------------------------------------------------------------
4 rules, 9 true positives, 16 true negatives, 0 mismatches
```

The `--strict` gate is wired into `.github/workflows/test.yml`, so a rule that
regresses cannot merge.

## Two bugs this harness caught

Worth reading, because they are the argument for the whole approach:

1. **`all of selection_*` could never fire.** The quantifier compared
   `hits >= Infinity`, which is always false — so the Android overlay rule,
   the most important one, silently detected nothing. Its fixtures reported
   three false negatives. A reviewer eyeballing the YAML would never have
   spotted it.
2. **The tokenizer rejected a bare `*` selection pattern.** `1 of *` parsed
   fine but the pattern was rejected as an identifier, throwing instead of
   matching — so the quantifier was unusable for the "every selection" case.

Both were found by fixtures failing, not by reading the code. That is the
argument for the whole approach.

## Known coverage gaps (not bugs — documented limitations)

- **`android_overlay_on_banker.yml` is keyword-based**, matching `bank`, `banc`,
  `wallet`, `payments` in the foreground package. It therefore **misses real
  targeted banks whose package names contain none of those words** — e.g.
  `com.ideomobile.hapoalim`, `com.discoverfinancial.mobile`,
  `com.csam.icici.bank.imobile` (that one is caught). This is captured as an
  explicit `expected: false` fixture so the gap is documented and measured
  rather than forgotten. The fix is a curated package allowlist, which trades
  recall for maintenance cost.
- **`dns_abuse_tld_c2.yml` is a hunt lead, not a verdict.** `.xyz`/`.top` are
  legitimately used. Expect noise; tune or scope it before promoting.
- **`proxy_apk_sideload.yml`** will fire on enterprise MDM/app-wrapping CDNs.
- **No correlation.** These are single-event rules; there is no `near`/`sequence`
  support, so multi-stage chains (download → install → overlay) are not detected.
- **Not validated against a live SIEM.** The subset is spec-shaped, but no rule
  has been diffed against `sigma-cli`'s backend output. That is the next step.

## Next steps

- Diff the subset against real `sigma-cli` conversions in CI to catch drift.
- Add `|cidr` and `|base64` so network and PowerShell rules are in scope.
- Emit Splunk SPL and Elastic EQL from the same rule set, and test the
  *converted* query, not just the internal predicate.
- Convert fixtures into an ATT&CK Navigator layer to visualise coverage.

## Licence

MIT — see [../LICENSE](../LICENSE).
