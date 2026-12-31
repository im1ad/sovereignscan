# Example Findings

## shadow_probe.elf — HIGH 95

**Findings:**
- STR-002 (medium): opened `/etc/shadow`
- BEH-001 (high): attempted access to credential-sensitive paths

**Score:** 25 + 60 + 10 (corroboration) = 95

**Verdict:** HIGH — multiple strong indicators, independently confirmed.

---

## shell_probe.elf — REVIEW 60

**Findings:**
- BEH-003 (high): `execve("/bin/sh", …)`

**Score:** 60

**Verdict:** REVIEW — strong behavioral indicator, no corroboration.

---

## net_probe.elf — REVIEW 25

**Findings:**
- BEH-002 (medium): `connect()` to 93.184.216.34:80

**Score:** 25

**Verdict:** REVIEW — network egress attempt, but no destination intelligence.

---

## statement.pdf — REVIEW 60

**Findings:**
- FILE-003 (high): executable content disguised with non-executable extension

**Score:** 60

**Verdict:** REVIEW — classic lure pattern, but could be a legitimate embedded
PE in a PDF (rare). Analyst discretion required.

---

## benign.elf — LOW 0

**Findings:**
- STR-001 (info): contains `/etc/passwd` string

**Score:** 0

**Verdict:** LOW — presence of a sensitive path in strings is not evidence of
malicious intent. Legitimate tools (passwd, useradd) contain these strings.
