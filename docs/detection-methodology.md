# Detection Methodology — rules v0.1.0

| Rule     | Detector | Severity | Rationale |
|----------|----------|----------|-----------|
| FILE-001 | filename | medium   | Document lure + executable final extension. Indicator of social engineering, not proof. Only known lure extensions fire (FP discipline). |
| FILE-002 | filename | high     | Bidi controls (U+202A–E, U+2066–9, LRM/RLM) have virtually no legitimate use in filenames; pure display deception. |
| FILE-003 | filename | high     | Executable content (PE/ELF) under a non-executable extension. Strong disguise signal. |
| FILE-004 | filename | medium   | Known extension contradicted by identified content. Never fires on unidentified content. |

Verdicts are NOT produced here. Findings feed the M3 decision engine.
Extensionless files are not judged by name (normal on Linux).

## Scoring & policy (policy v0.1.0)
Weights: info 0, low 5, medium 25, high 60.
Per detector: max weight + 5 per extra finding, capped at 75 (diminishing returns).
Corroboration: +10 when >= 2 independent detectors report non-info findings. Cap 100.
Policy: static incomplete -> UNKNOWN (structural). score >= 75 HIGH; >= 20 REVIEW;
else LOW ("no significant findings — not proof of safety").
Analyst 'malicious' -> HIGH policy override, versioned. 'benign' -> context only,
never an automatic allow; every rescan reassesses under current rules.

## Behavioral rules (M4, observed inside the disposable VM only)
BEH-001 high: access to credential/privilege-sensitive paths (/etc/shadow, ~/.ssh, ...).
BEH-002 medium: outbound network connection attempts.
BEH-003 high: spawning a shell process.
Behavioral findings are combined with static findings and re-scored; a failed
detonation forces the verdict to UNKNOWN (incomplete analysis).

## Supersession and reassessment

Rules are versioned. When a rule is corrected, `dsc reassess` re-analyzes
affected files under the current rules and marks older **static-only** scans
superseded. Scans with behavioral evidence are never superseded by a static
pass — re-detonation is required to refresh behavioral findings.

The effective assessment is the strongest non-superseded analysis. This can
raise a verdict (new evidence) or lower it (a corrected rule clearing its own
false positive), but never because a weaker analysis hid a stronger one.
