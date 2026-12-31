# Tuning Rules from Benchmark Results

The benchmark measures detection quality on labelled corpora. Use it to tune
rules deliberately, not by guessing.

## When to tune

- **High FPR on goodware**: a rule flags legitimate files → fix the rule logic
- **Low TPR on malware**: rules miss known malware → add indicators or lower thresholds
- **Per-family gaps**: specific malware families evade detection → targeted rules

## The tuning loop

1. Run benchmark: `python3 -m bench.runner --split test`
2. Inspect `top_fp_rules` and per-family breakdown
3. Identify the rule driving false positives (e.g., FILE-003 at 556 hits)
4. Examine the failing samples: what's the legitimate pattern?
5. Fix the rule logic (not just the weights)
6. Bump RULES_VERSION
7. Re-run benchmark, confirm improvement
8. Reassess production: `dsc reassess`

## Example: FILE-003 false positives (rules 0.3.1 → 0.4.0)

**Problem:** FILE-003 fired on 556 of 2705 goodware files (21% flag rate).

**Root cause:** the rule checked "extension not in EXECUTABLE_EXTENSIONS" — so
`libgomp.so.1.0.0` (suffix `.0`) was flagged. On Linux, dots are naming, not
type claims.

**Fix:** require the extension to **positively claim** a non-executable type
(pdf, jpg, txt…). Added `_CLAIMING_NON_EXECUTABLE` set derived from LURE_EXTENSIONS
and EXPECTED_MIME.

**Result:** flag rate dropped to 0.63% (17 of 2705). True positives preserved:
`statement.pdf` still fires FILE-003 → REVIEW 60.

**Lesson:** absence of a known executable extension is not a claim of disguise.
The benchmark found a rule that would have flagged `libc.so.6` on every Linux
system.

## What not to tune

- **Don't tune on the test split** — freeze it, tune on train. Test is for
  reporting, not development.
- **Don't adjust weights to hide a rule bug** — fix the logic, then measure.
- **Don't delete findings to reduce FPR** — false positives are information,
  not noise to suppress.
