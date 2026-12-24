# SovereignScan — Threat Model (v0.1)

## Assets
- Host integrity (the scanner must never become the infection vector)
- Evidence integrity (DB, reports, audit log)
- User trust in verdicts (a wrong "clean" is the worst failure mode)

## Trust boundaries
Everything entering via the collector is UNTRUSTED: file content, filenames,
extensions, HTTP headers, URLs. These are claims, never facts.

## Rules
1. Static analysis never executes untrusted files.
2. Quarantine and evidence dirs are 0700; reports 0600.
3. Every sample is keyed by SHA-256.
4. Analysis failure or absence => UNKNOWN, never CLEAN.
5. Behavioral analysis (M4) requires isolation; bubblewrap shares the host
   kernel and is NOT a VM. Live samples only in a disposable offline VM.
6. Every decision is explainable via stored findings.
7. Reports carry scanner_version and rules_version.
8. No external telemetry, no uploads, no cloud lookups.
9. Filenames/extensions/headers are never trusted for type decisions.
10. Analyst verdicts are versioned history, re-assessable — never a
    permanent trust override.

## Known attack surface of the scanner itself
libmagic (and pefile from M2) parse attacker-controlled bytes. Mitigations:
run as non-root, keep parsers updated, bounded reads, and later an AppArmor
profile for the scanner process itself.

## Non-goals
This is a risk-assessment tool, not a proof-of-safety engine. Windows PE
files are parsed, never executed on this host.

## M4 detonation policy (v0.1)
- strace telemetry is calibrated ONLY on allowlisted system binaries.
- bubblewrap shares the host kernel: containment for accidents, not a
  boundary against weaponized samples.
- Untrusted execution requires a disposable, offline VM with snapshots
  (QEMU/KVM): no network, no shared folders, revert after every run.
- Absence of observed behavior is never evidence of benignity
  (anti-ptrace, sleep-through, VM artifact checks).
